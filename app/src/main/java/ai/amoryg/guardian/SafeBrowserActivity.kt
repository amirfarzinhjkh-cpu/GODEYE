package ai.amoryg.guardian

import androidx.activity.ComponentActivity
import androidx.activity.OnBackPressedCallback
import android.app.AlertDialog
import android.graphics.Color
import android.os.Bundle
import android.view.ViewGroup
import android.view.inputmethod.EditorInfo
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.SslErrorHandler
import android.net.http.SslError
import android.webkit.SafeBrowsingResponse
import android.webkit.RenderProcessGoneDetail
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import ai.amoryg.guardian.core.detection.DomainAnalyzer
import ai.amoryg.guardian.core.detection.DomainIntelStore
import ai.amoryg.guardian.core.detection.RiskAction
import ai.amoryg.guardian.core.detection.RiskEngine
import ai.amoryg.guardian.core.detection.RiskSignals
import java.net.URLEncoder
import java.util.Locale

class SafeBrowserActivity : ComponentActivity() {
    private lateinit var addressBar: EditText
    private lateinit var webView: WebView
    private lateinit var analyzer: DomainAnalyzer
    private val riskEngine = RiskEngine()
    private val approvedHosts = mutableSetOf<String>()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.rgb(12, 14, 19))
        }
        val controls = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(8, 8, 8, 8)
        }
        addressBar = EditText(this).apply {
            hint = "آدرس سایت یا عبارت جست‌وجو"
            setSingleLine(true)
            setTextColor(Color.WHITE)
            setHintTextColor(Color.LTGRAY)
            setBackgroundColor(Color.rgb(35, 38, 46))
            imeOptions = EditorInfo.IME_ACTION_GO
            setOnEditorActionListener { _, actionId, _ ->
                if (actionId == EditorInfo.IME_ACTION_GO) {
                    openAddress()
                    true
                } else false
            }
        }
        val go = Button(this).apply {
            text = "برو"
            setOnClickListener { openAddress() }
        }
        controls.addView(addressBar, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        controls.addView(go)

        val banner = TextView(this).apply {
            text = "مرور امن آزمایشی • بررسی نام دامنه"
            setTextColor(Color.LTGRAY)
            textSize = 12f
            setPadding(12, 4, 12, 8)
        }

        val blockedHosts = getSharedPreferences("guardian_settings", MODE_PRIVATE)
            .getStringSet("blocked_domains", emptySet())?.toSet() ?: emptySet()
        val intelStore = DomainIntelStore(this)
        analyzer = DomainAnalyzer(
            knownGamblingDomains = blockedHosts,
            candidateDomainLookup = intelStore::isGamblingCandidate
        )

        webView = WebView(this)
        webView.settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true
            allowFileAccess = false
            allowContentAccess = false
            mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
            safeBrowsingEnabled = true
            javaScriptCanOpenWindowsAutomatically = false
            setSupportMultipleWindows(false)
        }
        webView.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                return inspectNavigation(view, request.url.toString())
            }

            @Suppress("DEPRECATION")
            override fun shouldOverrideUrlLoading(view: WebView, url: String): Boolean {
                return inspectNavigation(view, url)
            }

            override fun onReceivedSslError(
                view: WebView,
                handler: SslErrorHandler,
                error: SslError
            ) {
                // Never let users bypass certificate validation from this browser.
                handler.cancel()
                Toast.makeText(this@SafeBrowserActivity, "گواهی امنیتی سایت معتبر نیست؛ اتصال متوقف شد.", Toast.LENGTH_LONG).show()
            }

            override fun onSafeBrowsingHit(
                view: WebView,
                request: WebResourceRequest,
                threatType: Int,
                callback: SafeBrowsingResponse
            ) {
                callback.backToSafety(true)
                Toast.makeText(this@SafeBrowserActivity, "Google Safe Browsing این صفحه را خطرناک تشخیص داد.", Toast.LENGTH_LONG).show()
            }

            override fun onRenderProcessGone(
                view: WebView,
                detail: RenderProcessGoneDetail
            ): Boolean {
                (view.parent as? ViewGroup)?.removeView(view)
                view.destroy()
                Toast.makeText(this@SafeBrowserActivity, "پردازش مرورگر متوقف شد؛ صفحه را دوباره باز کن.", Toast.LENGTH_LONG).show()
                return true
            }
        }

        root.addView(controls)
        root.addView(banner)
        root.addView(webView, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f
        ))
        setContentView(root)
        installBackNavigation()
    }

    private fun openAddress() {
        val raw = addressBar.text.toString().trim()
        if (raw.isEmpty()) return
        val candidate = when {
            raw.startsWith("http://", ignoreCase = true) -> "https://" + raw.substringAfter("://")
            raw.contains("://") -> raw
            raw.contains(" ") -> "https://duckduckgo.com/?q=" + URLEncoder.encode(raw, "UTF-8")
            else -> "https://$raw"
        }
        navigateSafely(candidate)
    }

    /** App-initiated loadUrl calls do not pass through shouldOverrideUrlLoading. */
    private fun navigateSafely(url: String) {
        if (!inspectNavigation(webView, url)) {
            webView.loadUrl(url)
        }
    }

    private fun inspectNavigation(view: WebView, rawUrl: String): Boolean {
        val scheme = try {
            android.net.Uri.parse(rawUrl).scheme?.lowercase(Locale.ROOT)
        } catch (_: Exception) {
            null
        }
        if (scheme != "https") {
            Toast.makeText(this, "این نوع پیوند در مرورگر امن پشتیبانی نمی‌شود.", Toast.LENGTH_SHORT).show()
            return true
        }

        val analysis = analyzer.analyze(rawUrl)
        if (analysis == null) {
            Toast.makeText(this, "آدرس قابل بررسی نیست؛ باز نشد.", Toast.LENGTH_SHORT).show()
            return true
        }
        if (analysis.host in approvedHosts) return false

        val verdict = riskEngine.evaluate(
            RiskSignals(
                confirmedGamblingDomain = analysis.isKnownGamblingDomain,
                candidateGamblingDomain = analysis.isCandidateGamblingDomain,
                gamblingKeywordMatches = analysis.gamblingKeywordMatches,
                bettingOrCasinoIndicators = analysis.bettingOrCasinoIndicators,
                suspectedMirrorDomain = analysis.suspectedMirrorDomain,
                newlyObservedDomain = false
            )
        )

        when (verdict.action) {
            RiskAction.ALLOW -> return false
            RiskAction.BLOCK -> {
                showBlocked(analysis.host, verdict.reasons.joinToString("، "))
                return true
            }
            RiskAction.QUARANTINE -> {
                AlertDialog.Builder(this)
                    .setTitle("هشدار GUARDIAN")
                    .setMessage(
                        "این دامنه نشانه‌های مشکوک دارد:\n${analysis.host}\n\n" +
                            "امتیاز خطر: ${verdict.score}/100\n" +
                            verdict.reasons.joinToString("\n") +
                            "\n\nاین تشخیص قطعی نیست."
                    )
                    .setNegativeButton("باز نکن") { dialog, _ -> dialog.dismiss() }
                    .setPositiveButton("با مسئولیت خودم ادامه بده") { _, _ ->
                        approvedHosts.add(analysis.host)
                        navigateSafely(rawUrl)
                    }
                    .show()
                return true
            }
        }
    }

    private fun showBlocked(host: String, reason: String) {
        AlertDialog.Builder(this)
            .setTitle("دسترسی متوقف شد")
            .setMessage("دامنه مشکوک شناسایی شد:\n$host\n\n$reason")
            .setPositiveButton("متوجه شدم", null)
            .show()
    }

    private fun installBackNavigation() {
        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                if (::webView.isInitialized && webView.canGoBack()) {
                    webView.goBack()
                } else {
                    finish()
                }
            }
        })
    }

    override fun onDestroy() {
        if (::webView.isInitialized) {
            webView.stopLoading()
            webView.webViewClient = WebViewClient()
            webView.destroy()
        }
        super.onDestroy()
    }
}
