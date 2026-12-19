package dev.lattice.firewall
import android.content.res.Configuration
import android.graphics.Color
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsControllerCompat
import dev.lattice.firewall.ui.FirewallRoot
import dev.lattice.firewall.ui.LatticeTheme
class MainActivity : ComponentActivity() {
 override fun onCreate(savedInstanceState: Bundle?) {
  super.onCreate(savedInstanceState)
  WindowCompat.setDecorFitsSystemWindows(window, false)
  window.statusBarColor = Color.TRANSPARENT
  window.navigationBarColor = Color.TRANSPARENT
  val dark = (resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES
  WindowInsetsControllerCompat(window, window.decorView).apply {
   isAppearanceLightStatusBars = !dark
   isAppearanceLightNavigationBars = !dark
  }
  setContent { LatticeTheme { FirewallRoot() } }
 }
}
