package ai.amoryg.guardian

import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.os.Bundle
import android.view.Gravity
import android.view.ViewGroup
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView

class MainActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setPadding(32, 48, 32, 48)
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
            setPadding(0, 12, 0, 28)
        }
        val status = TextView(this).apply {
            text = "وضعیت: مرورگر امن آزمایشی\nمحافظت سراسری دستگاه هنوز فعال نیست."
            textSize = 14f
            setTextColor(Color.rgb(220, 220, 220))
            gravity = Gravity.CENTER
            setPadding(0, 0, 0, 28)
        }
        val browser = Button(this).apply {
            text = "باز کردن مرورگر امن"
            setOnClickListener {
                startActivity(Intent(this@MainActivity, SafeBrowserActivity::class.java))
            }
        }
        val note = TextView(this).apply {
            text = "بررسی فعلی روی نام دامنه انجام می‌شود؛ محتوای HTTPS و همه برنامه‌های گوشی را پوشش نمی‌دهد."
            textSize = 12f
            setTextColor(Color.GRAY)
            gravity = Gravity.CENTER
            setPadding(0, 24, 0, 0)
        }

        root.addView(title, ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        root.addView(subtitle)
        root.addView(status)
        root.addView(browser, ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        root.addView(note)
        setContentView(root)
    }
}
