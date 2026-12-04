package ai.amoryg.guardian

import android.app.Activity
import android.app.AlertDialog
import android.Manifest
import android.content.pm.PackageManager
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.WindowInsets
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import ai.amoryg.guardian.core.policy.DomainRecord
import ai.amoryg.guardian.core.detection.DomainIntelStore
import ai.amoryg.guardian.core.detection.DomainIntelSync

class MainActivity : Activity() {
    private val preferences by lazy { getSharedPreferences("guardian_settings", MODE_PRIVATE) }
    private lateinit var countLabel: TextView
    private lateinit var intelCountLabel: TextView
    private lateinit var domainInput: EditText
    private lateinit var statusDot: TextView
    private lateinit var statusBadge: TextView
    private lateinit var statusTitle: TextView
    private lateinit var statusDescription: TextView

    private val bg = Color.rgb(9, 11, 16)
    private val surface = Color.rgb(19, 23, 31)
    private val surface2 = Color.rgb(26, 31, 41)
    private val muted = Color.rgb(151, 160, 176)
    private val white = Color.rgb(242, 245, 250)
    private val accent = Color.rgb(225, 54, 72)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(24), dp(20), dp(28))
            setBackgroundColor(bg)
            layoutDirection = View.LAYOUT_DIRECTION_RTL
        }

        val header = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.RIGHT
        }
        header.addView(label("AMORYG", 13, accent, true))
        header.addView(label("GUARDIAN AI", 27, white, true).apply {
            letterSpacing = 0.08f
            setPadding(0, dp(2), 0, 0)
        })
        header.addView(label("محافظ هوشمند در برابر قمار و شرط‌بندی", 13, muted).apply {
            setPadding(0, dp(5), 0, dp(20))
        })
        content.addView(header)

        val statusCard = card(LinearLayout.VERTICAL).apply {
            setPadding(dp(18), dp(18), dp(18), dp(18))
            background = rounded(surface2, 22, accent, dp(1))
        }
        val statusTop = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        statusDot = TextView(this).apply {
            text = "●"
            textSize = 14f
            setTextColor(accent)
        }
        statusTop.addView(statusDot, LinearLayout.LayoutParams(dp(24), ViewGroup.LayoutParams.WRAP_CONTENT))
        statusTop.addView(label("وضعیت فعلی", 12, muted, true), LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        statusBadge = label("خاموش", 11, accent, true).apply {
            background = rounded(Color.rgb(59, 24, 34), 30)
            setPadding(dp(10), dp(5), dp(10), dp(5))
        }
        statusTop.addView(statusBadge)
        statusCard.addView(statusTop)
        statusTitle = label("محافظت DNS خاموش است", 19, white, true).apply {
            setPadding(0, dp(15), 0, dp(5))
        }
        statusCard.addView(statusTitle)
        statusDescription = label("با فعال‌سازی، فقط درخواست‌های DNS روی IPv4 برای دامنه‌های صریحاً مسدودشده بررسی می‌شوند.", 12, muted).apply {
            setLineSpacing(dp(3).toFloat(), 1f)
        }
        statusCard.addView(statusDescription)
        content.addView(statusCard, marginParams(bottom = 12))

        val protectButton = actionButton("فعال‌سازی محافظت DNS", accent, white)
        protectButton.setOnClickListener {
            AlertDialog.Builder(this)
                .setTitle("شفافیت و حریم خصوصی")
                .setMessage(
                    "GUARDIAN فقط درخواست‌های DNS روی IPv4 را بررسی می‌کند. " +
                        "برای دامنه‌های مجاز، درخواست تبدیل نام به IP از طریق DNS رمزنگاری‌شده " +
                        "(HTTPS) به Cloudflare یا Google ارسال می‌شود. " +
                        "این برنامه سابقه مرور را به سرور AMORYG ارسال نمی‌کند. " +
                        "فعال‌سازی VPN فقط پس از تأیید مجوز سیستمی انجام می‌شود."
                )
                .setNegativeButton("انصراف", null)
                .setPositiveButton("ادامه و درخواست مجوز") { _, _ ->
                    if (Build.VERSION.SDK_INT >= 33 &&
                        checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
                    ) {
                        requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), NOTIFICATION_REQUEST_CODE)
                    } else {
                        requestVpnAuthorization()
                    }
                }
                .show()
        }
        content.addView(protectButton, marginParams(height = dp(52), bottom = 8))

        val stopProtectionButton = actionButton("خاموش کردن محافظت DNS", surface2, white)
        stopProtectionButton.setOnClickListener { stopGuardianVpn() }
        content.addView(stopProtectionButton, marginParams(height = dp(48), bottom = 8))

        content.addView(label(
            "این نسخه فقط DNS روی IPv4 را بررسی می‌کند. با v2rayNG یا هر VPN دیگر هم‌زمان فعال نمی‌شود.",
            11, muted
        ).apply {
            setPadding(dp(2), dp(2), dp(2), dp(14))
            setLineSpacing(dp(2).toFloat(), 1f)
        })

        val browserButton = actionButton("باز کردن مرورگر امن", accent, white)
        browserButton.setOnClickListener {
            startActivity(Intent(this, SafeBrowserActivity::class.java))
        }
        content.addView(browserButton, marginParams(height = dp(54), bottom = 18))

        content.addView(sectionTitle("نمای کلی"))
        val stats = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val countCard = statCard("۰", "دامنه مسدودشده")
        val modeCard = statCard("WEB", "محدوده فعلی")
        stats.addView(countCard, LinearLayout.LayoutParams(0, dp(86), 1f).apply { marginEnd = dp(7) })
        stats.addView(modeCard, LinearLayout.LayoutParams(0, dp(86), 1f).apply { marginStart = dp(7) })
        content.addView(stats, marginParams(bottom = 14))
        countLabel = countCard.getChildAt(0) as TextView
        updateCount()

        val intelCard = card(LinearLayout.VERTICAL).apply {
            setPadding(dp(16), dp(15), dp(16), dp(15))
        }
        intelCard.addView(label("بانک اطلاعاتی دامنه‌های قمار", 15, white, true))
        intelCountLabel = label("در حال بررسی بانک محلی…", 12, muted).apply {
            setPadding(0, dp(7), 0, dp(10))
            setLineSpacing(dp(2).toFloat(), 1f)
        }
        intelCard.addView(intelCountLabel)
        val syncButton = actionButton("به‌روزرسانی بانک اطلاعاتی", surface2, white)
        syncButton.setOnClickListener {
            syncButton.isEnabled = false
            syncButton.text = "در حال دریافت فهرست‌ها…"
            DomainIntelSync(this).sync { result ->
                runOnUiThread {
                    syncButton.isEnabled = true
                    syncButton.text = "به‌روزرسانی دوباره"
                    result.onSuccess { report ->
                        val sources = report.sourceCounts.entries.joinToString("\n") { (source, count) ->
                            "$source: $count"
                        }
                        val errors = if (report.errors.isEmpty()) "" else
                            "\nخطای منبع: " + report.errors.joinToString("؛ ")
                        intelCountLabel.text =
                            "مجموع دامنه‌های کاندید: ${report.totalCandidates}\n$sources$errors\nاین موارد فقط هشدار می‌دهند و خودکار مسدود نمی‌شوند."
                        Toast.makeText(this, "بانک اطلاعاتی به‌روزرسانی شد.", Toast.LENGTH_SHORT).show()
                    }.onFailure { error ->
                        val count = DomainIntelStore(this).countGamblingCandidates()
                        intelCountLabel.text =
                            "دامنه‌های ذخیره‌شده: $count\nبه‌روزرسانی انجام نشد؛ داده قبلی حفظ شد.\n${error.message ?: "خطای نامشخص"}"
                        Toast.makeText(this, "دریافت بانک ناموفق بود.", Toast.LENGTH_LONG).show()
                    }
                }
            }
        }
        intelCard.addView(syncButton, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(48)))
        content.addView(intelCard, marginParams(bottom = 18))
        refreshIntelCount()

        content.addView(sectionTitle("فهرست مسدودسازی"))
        val domainsCard = card(LinearLayout.VERTICAL).apply {
            setPadding(dp(16), dp(16), dp(16), dp(16))
        }
        domainsCard.addView(label("افزودن دامنه", 15, white, true))
        domainsCard.addView(label("مثال: example.com", 11, muted).apply {
            setPadding(0, dp(4), 0, dp(12))
        })
        domainInput = EditText(this).apply {
            hint = "نام دامنه را وارد کن"
            textSize = 14f
            setTextColor(white)
            setHintTextColor(muted)
            setSingleLine(true)
            textDirection = View.TEXT_DIRECTION_LTR
            gravity = Gravity.CENTER_VERTICAL or Gravity.LEFT
            setPadding(dp(13), 0, dp(13), 0)
            background = rounded(bg, 12, Color.rgb(53, 61, 75), dp(1))
        }
        domainsCard.addView(domainInput, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(50)))
        val addButton = actionButton("افزودن به فهرست", surface2, white)
        addButton.setOnClickListener { addDomain() }
        domainsCard.addView(addButton, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(48)).apply {
            topMargin = dp(10)
        })
        content.addView(domainsCard, marginParams(bottom = 18))

        val scopeCard = card(LinearLayout.VERTICAL).apply {
            setPadding(dp(16), dp(15), dp(16), dp(15))
        }
        scopeCard.addView(label("محدودیت نسخه فعلی", 15, white, true))
        scopeCard.addView(label(
            "این نسخه محتوای HTTPS را نمی‌خواند و همه روش‌های DNS را پوشش نمی‌دهد. برای کار هم‌زمان با v2rayNG باید روش یکپارچه‌سازی جداگانه طراحی شود.",
            12, muted
        ).apply {
            setPadding(0, dp(7), 0, 0)
            setLineSpacing(dp(3).toFloat(), 1f)
        })
        content.addView(scopeCard)

        content.addView(label("حریم خصوصی: تحلیل دامنه‌ها روی دستگاه انجام می‌شود.", 10, muted).apply {
            gravity = Gravity.CENTER
            setPadding(0, dp(22), 0, 0)
        })

        val scroll = ScrollView(this).apply {
            isFillViewport = true
            clipToPadding = false
            setBackgroundColor(bg)
            addView(content)
            // Android 15+ enforces edge-to-edge for targetSdk 35. Keep the
            // dashboard clear of status/navigation bars on compact phones.
            setOnApplyWindowInsetsListener { _, insets ->
                val verticalInsets = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    val bars = insets.getInsets(WindowInsets.Type.systemBars())
                    Pair(bars.top, bars.bottom)
                } else {
                    @Suppress("DEPRECATION")
                    Pair(insets.systemWindowInsetTop, insets.systemWindowInsetBottom)
                }
                content.setPadding(
                    dp(20),
                    dp(24) + verticalInsets.first,
                    dp(20),
                    dp(28) + verticalInsets.second
                )
                insets
            }
        }
        setContentView(scroll)
        scroll.requestApplyInsets()
    }

    override fun onResume() {
        super.onResume()
        if (::statusDot.isInitialized) refreshProtectionStatus()
    }

    private fun refreshProtectionStatus() {
        val active = preferences.getBoolean("vpn_active", false) &&
            preferences.getInt("vpn_pid", -1) == android.os.Process.myPid()
        val green = Color.rgb(55, 190, 125)
        val badgeBg = if (active) Color.rgb(19, 55, 43) else Color.rgb(59, 24, 34)
        statusDot.setTextColor(if (active) green else accent)
        statusBadge.text = if (active) "فعال" else "خاموش"
        statusBadge.setTextColor(if (active) green else accent)
        statusBadge.background = rounded(badgeBg, 30)
        statusTitle.text = if (active) "محافظت DNS فعال است" else "محافظت DNS خاموش است"
        statusDescription.text = if (active) {
            "تونل محلی فعال است. دامنه‌های مسدودشده بررسی می‌شوند؛ DNS مجاز با HTTPS رمزنگاری‌شده به سرویس‌دهنده انتخابی ارسال می‌شود."
        } else {
            "با فعال‌سازی، فقط درخواست‌های DNS روی IPv4 برای دامنه‌های صریحاً مسدودشده بررسی می‌شوند."
        }
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == NOTIFICATION_REQUEST_CODE) {
            if (grantResults.firstOrNull() != PackageManager.PERMISSION_GRANTED) {
                Toast.makeText(this, "بدون مجوز اعلان، هشدارهای فوری ممکن است نمایش داده نشوند.", Toast.LENGTH_LONG).show()
            }
            requestVpnAuthorization()
        }
    }

    private fun requestVpnAuthorization() {
        val permissionIntent = VpnService.prepare(this)
        if (permissionIntent != null) {
            startActivityForResult(permissionIntent, VPN_REQUEST_CODE)
        } else {
            startGuardianVpn()
        }
    }

    @Deprecated("Deprecated in Android API 33")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == VPN_REQUEST_CODE) {
            if (resultCode == RESULT_OK) startGuardianVpn()
            else Toast.makeText(this, "مجوز VPN داده نشد؛ محافظت فعال نشد.", Toast.LENGTH_LONG).show()
        }
    }

    private fun startGuardianVpn() {
        val serviceIntent = Intent(this, GuardianVpnService::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(serviceIntent)
        } else {
            startService(serviceIntent)
        }
        Toast.makeText(this, "درخواست فعال‌سازی محافظت DNS ارسال شد.", Toast.LENGTH_SHORT).show()
    }

    private fun stopGuardianVpn() {
        stopService(Intent(this, GuardianVpnService::class.java))
        Toast.makeText(this, "درخواست خاموش‌کردن محافظت ارسال شد.", Toast.LENGTH_SHORT).show()
    }

    private fun addDomain() {
        val host = DomainRecord.normalizeHost(domainInput.text.toString())
        if (host == null) {
            Toast.makeText(this, "یک دامنه معتبر وارد کن.", Toast.LENGTH_SHORT).show()
            return
        }
        val current = preferences.getStringSet("blocked_domains", emptySet())?.toMutableSet() ?: mutableSetOf()
        current.add(host)
        preferences.edit().putStringSet("blocked_domains", current).apply()
        domainInput.text.clear()
        updateCount()
        Toast.makeText(this, "دامنه به فهرست مرورگر امن اضافه شد.", Toast.LENGTH_SHORT).show()
    }

    private fun updateCount() {
        val count = preferences.getStringSet("blocked_domains", emptySet())?.size ?: 0
        countLabel.text = count.toString()
    }

    private fun refreshIntelCount() {
        val count = DomainIntelStore(this).countGamblingCandidates()
        intelCountLabel.text = "دامنه‌های کاندید ذخیره‌شده: $count\nبرای دریافت آخرین فهرست‌ها، به‌روزرسانی را بزن."
    }

    private fun sectionTitle(value: String) = label(value, 15, white, true).apply {
        setPadding(0, 0, 0, dp(10))
    }

    private fun statCard(value: String, caption: String): LinearLayout {
        return card(LinearLayout.VERTICAL).apply {
            setPadding(dp(14), dp(12), dp(14), dp(12))
            addView(label(value, 22, white, true))
            addView(label(caption, 11, muted).apply { setPadding(0, dp(3), 0, 0) })
        }
    }

    private fun card(orientation: Int): LinearLayout = LinearLayout(this).apply {
        this.orientation = orientation
        background = rounded(surface, 18)
        layoutDirection = View.LAYOUT_DIRECTION_RTL
    }

    private fun label(value: String, size: Int, color: Int, bold: Boolean = false) =
        TextView(this).apply {
            text = value
            textSize = size.toFloat()
            setTextColor(color)
            gravity = Gravity.RIGHT
            textDirection = View.TEXT_DIRECTION_RTL
            if (bold) typeface = Typeface.create("sans-serif", Typeface.BOLD)
        }

    private fun actionButton(value: String, color: Int, textColor: Int) =
        Button(this).apply {
            text = value
            textSize = 14f
            isAllCaps = false
            setTextColor(textColor)
            background = rounded(color, 14)
            typeface = Typeface.create("sans-serif", Typeface.BOLD)
            stateListAnimator = null
        }

    private fun rounded(color: Int, radius: Int, stroke: Int? = null, strokeWidth: Int = 0) =
        GradientDrawable().apply {
            setColor(color)
            cornerRadius = dp(radius).toFloat()
            if (stroke != null) setStroke(strokeWidth, stroke)
        }

    private fun marginParams(bottom: Int = 0, height: Int = ViewGroup.LayoutParams.WRAP_CONTENT) =
        LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, height).apply {
            bottomMargin = bottom
        }

    private fun dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()

    companion object {
        private const val VPN_REQUEST_CODE = 7313
        private const val NOTIFICATION_REQUEST_CODE = 7314
    }
}
