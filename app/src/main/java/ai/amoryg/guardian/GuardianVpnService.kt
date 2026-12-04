package ai.amoryg.guardian

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.Process
import ai.amoryg.guardian.core.detection.DomainIntelStore
import androidx.core.app.NotificationCompat
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.InetAddress
import java.util.concurrent.TimeUnit
import okhttp3.Dns
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.ConcurrentHashMap
import kotlin.concurrent.thread

/**
 * Opt-in DNS-only VPN prototype.
 *
 * It routes only DNS traffic addressed to the private DNS endpoint into the TUN.
 * All other IP traffic remains outside this VPN. It blocks only domains explicitly
 * stored in guardian_settings/blocked_domains. Candidate-feed matches only trigger warnings.
 *
 * Android permits one active VPN per user/profile, so this cannot run alongside
 * v2rayNG as a separate VPN.
 */
class GuardianVpnService : VpnService() {
    private var tunnel: ParcelFileDescriptor? = null
    private val running = AtomicBoolean(false)
    private val intelStore by lazy { DomainIntelStore(this) }
    private val warnedCandidates = ConcurrentHashMap.newKeySet<String>()
    private val dohClient by lazy {
        OkHttpClient.Builder()
            .dns(object : Dns {
                override fun lookup(hostname: String): List<InetAddress> {
                    return when {
                        hostname.equals(DOH_CLOUDFLARE_HOST, ignoreCase = true) ->
                            listOf(InetAddress.getByAddress(hostname, CLOUDFLARE_DOH_IP))
                        hostname.equals(DOH_GOOGLE_HOST, ignoreCase = true) ->
                            listOf(InetAddress.getByAddress(hostname, GOOGLE_DOH_IP))
                        else -> Dns.SYSTEM.lookup(hostname)
                    }
                }
            })
            .connectTimeout(3, TimeUnit.SECONDS)
            .readTimeout(3, TimeUnit.SECONDS)
            .callTimeout(5, TimeUnit.SECONDS)
            .build()
    }
    private var worker: Thread? = null
    @Volatile private var latestStartId: Int = 0

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        latestStartId = startId
        createNotificationChannel()
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIFICATION_ID, buildNotification(), ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, buildNotification())
        }
        if (!running.get()) establishTunnel(startId)
        return START_STICKY
    }

    private fun establishTunnel(startId: Int) {
        val descriptor = try {
            Builder()
                .setSession("AMORYG GUARDIAN DNS")
                .setMtu(1500)
                .addAddress(TUN_ADDRESS, 32)
                .addDnsServer(DNS_GATEWAY)
                .addRoute(DNS_GATEWAY, 32)
                .establish()
        } catch (_: Exception) {
            null
        }

        if (descriptor == null) {
            getSharedPreferences("guardian_settings", MODE_PRIVATE).edit().putBoolean("vpn_active", false).apply()
            stopSelfResult(startId)
            return
        }

        tunnel = descriptor
        running.set(true)
        getSharedPreferences("guardian_settings", MODE_PRIVATE).edit().putBoolean("vpn_active", true).putInt("vpn_pid", Process.myPid()).apply()
        worker = thread(name = "guardian-dns-tunnel", isDaemon = true) {
            processPackets(descriptor)
        }
    }

    private fun processPackets(descriptor: ParcelFileDescriptor) {
        try {
            val input = FileInputStream(descriptor.fileDescriptor)
            val output = FileOutputStream(descriptor.fileDescriptor)
            val buffer = ByteArray(65535)
            while (running.get()) {
                val length = input.read(buffer)
                if (length <= 0) break
                val packet = buffer.copyOf(length)
                val parsed = parseDnsPacket(packet) ?: continue
                if (intelStore.isGamblingCandidate(parsed.host) && warnedCandidates.add(parsed.host)) {
                    showCandidateWarning(parsed.host)
                }
                val response = if (isBlocked(parsed.host)) {
                    makeDnsError(parsed.dnsPayload, 3)
                } else {
                    forwardDns(parsed.dnsPayload) ?: makeDnsError(parsed.dnsPayload, 2)
                }

                val replyPacket = buildIpv4UdpPacket(
                    source = DNS_GATEWAY_IP,
                    destination = parsed.clientIp,
                    sourcePort = 53,
                    destinationPort = parsed.clientPort,
                    payload = response
                )
                output.write(replyPacket)
            }
        } catch (_: Exception) {
            // The system may close the TUN or revoke VPN permission at any time.
        } finally {
            running.set(false)
            try { descriptor.close() } catch (_: Exception) {}
            if (tunnel === descriptor) {
                tunnel = null
                getSharedPreferences("guardian_settings", MODE_PRIVATE).edit().putBoolean("vpn_active", false).apply()
            }
            worker = null
            // Stop only against the newest start request. A stale worker must not
            // stop a service instance that received a later start command.
            stopSelfResult(latestStartId)
        }
    }

    private data class DnsQuery(
        val host: String,
        val dnsPayload: ByteArray,
        val clientIp: ByteArray,
        val clientPort: Int
    )

    private fun parseDnsPacket(packet: ByteArray): DnsQuery? {
        if (packet.size < 28 || (packet[0].toInt() ushr 4 and 0x0f) != 4) return null
        val ipHeaderLength = (packet[0].toInt() and 0x0f) * 4
        if (ipHeaderLength < 20 || packet.size < ipHeaderLength + 8) return null
        val ipTotalLength = readU16(packet, 2)
        if (ipTotalLength < ipHeaderLength + 8 || ipTotalLength > packet.size) return null
        // Do not parse fragmented IPv4 datagrams: this service has no reassembly layer.
        val fragmentField = readU16(packet, 6)
        if ((fragmentField and 0x3fff) != 0 || (fragmentField and 0x8000) != 0) return null
        if (packet[9].toInt() and 0xff != 17) return null // UDP only
        val udpOffset = ipHeaderLength
        val destinationPort = readU16(packet, udpOffset + 2)
        if (destinationPort != 53) return null
        val udpLength = readU16(packet, udpOffset + 4)
        if (udpLength < 8 || udpOffset + udpLength > ipTotalLength) return null
        val dnsOffset = udpOffset + 8
        val dns = packet.copyOfRange(dnsOffset, udpOffset + udpLength)
        if (dns.size < 17 || (dns[2].toInt() and 0x80) != 0) return null
        if ((dns[2].toInt() and 0x78) != 0 || readU16(dns, 4) != 1) return null

        val host = readDnsQuestionHost(dns) ?: return null
        return DnsQuery(
            host = host,
            dnsPayload = dns,
            clientIp = packet.copyOfRange(12, 16),
            clientPort = readU16(packet, udpOffset)
        )
    }

    private fun dnsQuestionEnd(dns: ByteArray): Int? {
        if (dns.size < 17 || readU16(dns, 4) != 1) return null
        var offset = 12
        var wireNameLength = 1
        var labelCount = 0
        while (true) {
            if (offset >= dns.size) return null
            val size = dns[offset++].toInt() and 0xff
            if (size == 0) break
            // Compression pointers and reserved label encodings are not valid in QNAME.
            if ((size and 0xc0) != 0 || size > 63 || offset + size > dns.size) return null
            wireNameLength += size + 1
            if (wireNameLength > 255) return null
            if (dns.copyOfRange(offset, offset + size).any { (it.toInt() and 0xff) !in 0x21..0x7e }) return null
            offset += size
            labelCount++
            if (labelCount > 127) return null
        }
        if (labelCount == 0 || offset + 4 > dns.size) return null
        return offset + 4
    }

    private fun readDnsQuestionHost(dns: ByteArray): String? {
        if (dnsQuestionEnd(dns) == null) return null
        var offset = 12
        val labels = mutableListOf<String>()
        while (offset < dns.size) {
            val size = dns[offset++].toInt() and 0xff
            if (size == 0) break
            labels.add(dns.copyOfRange(offset, offset + size).toString(Charsets.US_ASCII))
            offset += size
        }
        return labels.joinToString(".").lowercase().takeIf { it.length <= 253 }
    }

    private fun isBlocked(host: String): Boolean {
        val domains = getSharedPreferences("guardian_settings", MODE_PRIVATE)
            .getStringSet("blocked_domains", emptySet()) ?: emptySet()
        return domains.any { entry ->
            val domain = entry.trim().trim('.').lowercase()
            domain.isNotEmpty() && (host == domain || host.endsWith(".$domain"))
        }
    }

    private fun makeDnsError(query: ByteArray, rcode: Int): ByteArray {
        val response = query.copyOf()
        val flags = readU16(response, 2)
        writeU16(response, 2, (flags and 0x0100) or 0x8000 or 0x0080 or (rcode and 0x0f))
        writeU16(response, 6, 0)
        writeU16(response, 8, 0)
        writeU16(response, 10, 0)
        return response
    }

    private fun forwardDns(query: ByteArray): ByteArray? {
        if (query.size < 17 || (query[2].toInt() and 0x80) != 0) return null
        val expectedId = readU16(query, 0)
        val expectedHost = readDnsQuestionHost(query) ?: return null
        val endpoints = listOf(
            DOH_CLOUDFLARE_URL,
            DOH_GOOGLE_URL
        )
        for (endpoint in endpoints) {
            try {
                val request = Request.Builder()
                    .url(endpoint)
                    .header("Accept", DOH_MIME)
                    .post(query.toRequestBody(DOH_MEDIA_TYPE))
                    .build()
                dohClient.newCall(request).execute().use { response ->
                    if (!response.isSuccessful) return@use
                    val contentType = response.header("Content-Type")
                        ?.substringBefore(';')?.trim()
                    if (!contentType.equals(DOH_MIME, ignoreCase = true)) return@use
                    val body = response.body ?: return@use
                    if (body.contentLength() > MAX_DNS_RESPONSE_BYTES) return@use
                    val boundedBuffer = ByteArray(MAX_DNS_RESPONSE_BYTES.toInt() + 1)
                    var receivedBytes = 0
                    val stream = body.byteStream()
                    while (receivedBytes < boundedBuffer.size) {
                        val count = stream.read(
                            boundedBuffer,
                            receivedBytes,
                            boundedBuffer.size - receivedBytes
                        )
                        if (count < 0) break
                        receivedBytes += count
                    }
                    if (receivedBytes > MAX_DNS_RESPONSE_BYTES.toInt()) return@use
                    val dnsResponse = boundedBuffer.copyOf(receivedBytes)
                    if (dnsResponse.size < 17 ||
                        readU16(dnsResponse, 0) != expectedId
                    ) return@use
                    val queryQuestionEnd = dnsQuestionEnd(query) ?: return@use
                    val responseQuestionEnd = dnsQuestionEnd(dnsResponse) ?: return@use
                    if ((dnsResponse[2].toInt() and 0x80) == 0 ||
                        (dnsResponse[2].toInt() and 0x78) != (query[2].toInt() and 0x78) ||
                        readDnsQuestionHost(dnsResponse) != expectedHost ||
                        responseQuestionEnd - 12 != queryQuestionEnd - 12 ||
                        readU16(dnsResponse, responseQuestionEnd - 4) != readU16(query, queryQuestionEnd - 4) ||
                        readU16(dnsResponse, responseQuestionEnd - 2) != readU16(query, queryQuestionEnd - 2)
                    ) return@use
                    return dnsResponse
                }
            } catch (_: Exception) {
                // Try the second encrypted resolver; never fall back to plaintext DNS.
            }
        }
        return null
    }

    private fun buildIpv4UdpPacket(
        source: ByteArray,
        destination: ByteArray,
        sourcePort: Int,
        destinationPort: Int,
        payload: ByteArray
    ): ByteArray {
        val udpLength = 8 + payload.size
        val packet = ByteArray(20 + udpLength)
        packet[0] = 0x45
        packet[1] = 0
        writeU16(packet, 2, packet.size)
        writeU16(packet, 4, 0)
        writeU16(packet, 6, 0x4000)
        packet[8] = 64
        packet[9] = 17
        source.copyInto(packet, 12)
        destination.copyInto(packet, 16)
        writeU16(packet, 10, checksum(packet, 0, 20))
        writeU16(packet, 20, sourcePort)
        writeU16(packet, 22, destinationPort)
        writeU16(packet, 24, udpLength)
        writeU16(packet, 26, 0) // IPv4 permits a zero UDP checksum.
        payload.copyInto(packet, 28)
        return packet
    }

    private fun checksum(data: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var index = offset
        while (index < offset + length) {
            val high = data[index].toInt() and 0xff
            val low = if (index + 1 < offset + length) data[index + 1].toInt() and 0xff else 0
            sum += (high shl 8) or low
            index += 2
        }
        while ((sum ushr 16) != 0L) sum = (sum and 0xffff) + (sum ushr 16)
        return sum.inv().toInt() and 0xffff
    }

    private fun readU16(data: ByteArray, offset: Int): Int =
        ((data[offset].toInt() and 0xff) shl 8) or (data[offset + 1].toInt() and 0xff)

    private fun writeU16(data: ByteArray, offset: Int, value: Int) {
        data[offset] = (value ushr 8).toByte()
        data[offset + 1] = value.toByte()
    }

    private fun showCandidateWarning(host: String) {
        val warning = NotificationCompat.Builder(this, WARNING_CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle("لطفاً قمار نکن")
            .setContentText("این دامنه در بانک قمار کاندید است: $host")
            .setStyle(NotificationCompat.BigTextStyle().bigText(
                "لطفاً قمار نکن. دامنه $host در فهرست کاندیدهای قمار دیده شده؛ این هشدار قطعی نیست."
            ))
            .setAutoCancel(true)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .build()
        getSystemService(NotificationManager::class.java).notify(
            WARNING_NOTIFICATION_BASE + (host.hashCode() and 0x0fffffff),
            warning
        )
    }

    private fun buildNotification(): Notification {
        val openApp = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("AMORYG GUARDIAN فعال است")
            .setContentText("فقط DNS دامنه‌های مسدودشده بررسی می‌شود.")
            .setContentIntent(openApp)
            .setOngoing(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .build()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val manager = getSystemService(NotificationManager::class.java)
            manager.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "محافظت سراسری", NotificationManager.IMPORTANCE_LOW)
            )
            manager.createNotificationChannel(
                NotificationChannel(WARNING_CHANNEL_ID, "هشدارهای قمار", NotificationManager.IMPORTANCE_HIGH)
            )
        }
    }

    override fun onRevoke() {
        stopTunnel()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopTunnel()
        super.onDestroy()
    }

    private fun stopTunnel() {
        running.set(false)
        try { tunnel?.close() } catch (_: Exception) {}
        tunnel = null
        getSharedPreferences("guardian_settings", MODE_PRIVATE).edit().putBoolean("vpn_active", false).apply()
        worker?.interrupt()
        worker = null
    }

    companion object {
        const val ACTION_STOP = "ai.amoryg.guardian.STOP_VPN"
        private const val CHANNEL_ID = "guardian_protection"
        private const val WARNING_CHANNEL_ID = "guardian_gambling_warnings"
        private const val WARNING_NOTIFICATION_BASE = 9000
        private const val NOTIFICATION_ID = 7312
        private const val DOH_CLOUDFLARE_HOST = "cloudflare-dns.com"
        private const val DOH_GOOGLE_HOST = "dns.google"
        private const val DOH_CLOUDFLARE_URL = "https://cloudflare-dns.com/dns-query"
        private const val DOH_GOOGLE_URL = "https://dns.google/dns-query"
        private const val DOH_MIME = "application/dns-message"
        private const val MAX_DNS_RESPONSE_BYTES = 4096L
        private val DOH_MEDIA_TYPE = DOH_MIME.toMediaType()
        private val CLOUDFLARE_DOH_IP = byteArrayOf(1, 1, 1, 1)
        private val GOOGLE_DOH_IP = byteArrayOf(8, 8, 8, 8)
        private const val TUN_ADDRESS = "10.111.0.2"
        private const val DNS_GATEWAY = "10.111.0.1"
        private val DNS_GATEWAY_IP = byteArrayOf(10, 111, 0, 1)
    }
}
