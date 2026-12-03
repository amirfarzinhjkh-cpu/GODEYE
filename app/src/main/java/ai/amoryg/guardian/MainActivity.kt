package ai.amoryg.guardian

import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.os.Bundle
import android.view.Gravity
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import ai.amoryg.guardian.core.policy.DomainRecord

class MainActivity : Activity() {
    private val preferences by lazy { getSharedPreferences("guardian_settings", MODE_PRIVATE) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setPadding(28, 40, 28, 40)
            setBackgroundColor(Color.rgb(12, 14, 19))
        }

        val title = TextView(this).apply {
            text = "AMORYG GUARDIAN"
            textSize = 26f
            setTextColor(Color.WHITE)
            gravity = Gravity.CENTER
        }
        val subtitle = TextView(this).apply {
            text = "محافظ هوشمند در برابر سایت‌های شرط‌بندی"
            textSize = 15f
            setTextColor(Color.LTGRAY)
            gravity = Gravity.CENTER
            setPadding(0, 12, 0, 24)
        }
        val status = TextView(this).apply {
            text = "وضعیت: مرورگر امن آزمایشی\nمحافظت سراسری دستگاه هنوز فعال نیست."
            textSize = 14f
            setTextColor(Color.rgb(220, 220, 220))
            gravity = Gravity.CENTER
            setPadding(0, 0, 0, 20)
        }
        val browser = Button(this).apply {
            text = "باز کردن مرورگر امن"
            setOnClickListener {
                startActivity(Intent(this@MainActivity, SafeBrowserActivity::class.java))
            }
        }
        val domainInput = EditText(this).apply {
            hint = "دامنه برای مسدودسازی دستی"
            setSingleLine(true)
            setTextColor(Color.WHITE)
            setHintTextColor(Color.LTGRAY)
            setPadding(12, 8, 12, 8)
        }
        val addDomain = Button(this).apply {
            text = "افزودن به فهرست مسدود"
            setOnClickListener {
                val host = DomainRecord.normalizeHost(domainInput.text.toString())
                if (host == null) {
                    Toast.makeText(this@MainActivity, "دامنه معتبر وارد کن.", Toast.LENGTH_SHORT).show()
                } else {
                    val current = preferences.getStringSet("blocked_domains", emptySet())?.toMutableSet() ?: mutableSetOf()
                    current.add(host)
                    preferences.edit().putStringSet("blocked_domains", current).apply()
                    domainInput.text.clear()
                    updateCount(countLabel)
                    Toast.makeText(this@MainActivity, "دامنه در مرورگر امن مسدود شد.", Toast.LENGTH_SHORT).show()
                }
            }
        }
        countLabel = TextView(this).apply {
            setTextColor(Color.LTGRAY)
            textSize = 13f
            gravity = Gravity.CENTER
            setPadding(0, 12, 0, 8)
        }
        updateCount(countLabel)

        val note = TextView(this).apply {
            text = "مسدودسازی فعلاً فقط در مرورگر داخلی اعمال می‌شود. تشخیص خودکار هنوز آزمایشی است."
            textSize = 12f
            setTextColor(Color.GRAY)
            gravity = Gravity.CENTER
            setPadding(0, 20, 0, 0)
        }

        root.addView(title, ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        root.addView(subtitle)
        root.addView(status)
        root.addView(browser, ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        root.addView(domainInput, ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        root.addView(addDomain, ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        root.addView(countLabel)
        root.addView(note)
        setContentView(root)
    }

    private lateinit var countLabel: TextView

    private fun updateCount(label: TextView) {
        val count = preferences.getStringSet("blocked_domains", emptySet())?.size ?: 0
        label.text = "دامنه‌های مسدودشده: $count"
    }
}
