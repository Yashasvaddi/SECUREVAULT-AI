// Replaces the MainActivity that `tauri android init` generates (copied over it in android.yml).
package ai.securevault.salvage

import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.view.View
import android.view.WindowManager
import androidx.activity.SystemBarStyle
import androidx.activity.enableEdgeToEdge
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat

class MainActivity : TauriActivity() {
  override fun onCreate(savedInstanceState: Bundle?) {
    // The app is always light: dark status bar icons, also when the phone is in dark mode.
    val light = SystemBarStyle.light(Color.TRANSPARENT, Color.TRANSPARENT)
    enableEdgeToEdge(light, light)
    super.onCreate(savedInstanceState)

    // Android 15 draws apps under the system bars and the keyboard, and only newer WebViews tell
    // the page about it. Keep the page clear of both here, so it is the same on every phone.
    @Suppress("DEPRECATION") // before Android 11 the keyboard's size is only reported with this
    window.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE)
    ViewCompat.setOnApplyWindowInsetsListener(findViewById<View>(android.R.id.content)) { v, insets ->
      val i = insets.getInsets(
        WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout() or WindowInsetsCompat.Type.ime()
      )
      v.setPadding(i.left, i.top, i.right, i.bottom)
      WindowInsetsCompat.CONSUMED
    }
    // Behind the bars: the ends of the page's own gradient (style.css, body).
    window.setBackgroundDrawable(
      GradientDrawable(
        GradientDrawable.Orientation.TOP_BOTTOM,
        intArrayOf(Color.rgb(249, 248, 254), Color.rgb(149, 189, 241))
      )
    )
  }
}
