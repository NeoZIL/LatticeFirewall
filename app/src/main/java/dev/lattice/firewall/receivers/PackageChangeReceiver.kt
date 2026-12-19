package dev.lattice.firewall.receivers
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import dev.lattice.firewall.data.FirewallRepository
import dev.lattice.firewall.firewall.RootFirewall
import java.util.concurrent.Executors
class PackageChangeReceiver : BroadcastReceiver() {
 override fun onReceive(context: Context, intent: Intent) {
  if (intent.action !in setOf(Intent.ACTION_PACKAGE_ADDED, Intent.ACTION_PACKAGE_REMOVED, Intent.ACTION_PACKAGE_REPLACED)) return
  val pending = goAsync()
  val appContext = context.applicationContext
  EXECUTOR.execute {
   try {
    val repository = FirewallRepository(appContext)
    val state = repository.load()
    if (state.firewallEnabled) {
     val result = RootFirewall.apply(appContext, state)
     if (!result.success) {
      RootFirewall.disable()
      repository.save(state.copy(firewallEnabled = false))
     }
    }
   } finally { pending.finish() }
  }
 }
 companion object { private val EXECUTOR = Executors.newSingleThreadExecutor() }
}
