package dev.lattice.firewall.tile
import android.os.Handler
import android.os.Looper
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import dev.lattice.firewall.data.FirewallRepository
import dev.lattice.firewall.data.FirewallState
import dev.lattice.firewall.firewall.RootFirewall
import java.util.concurrent.Executors
class FirewallTileService : TileService() {
 private val executor = Executors.newSingleThreadExecutor()
 override fun onStartListening() { super.onStartListening(); renderTile(FirewallRepository(this).load()) }
 override fun onClick() {
  super.onClick()
  val repository = FirewallRepository(this)
  val current = repository.load()
  val next = current.copy(firewallEnabled = !current.firewallEnabled)
  qsTile?.let { tile -> tile.state = Tile.STATE_UNAVAILABLE; tile.label = "Applying…"; tile.updateTile() }
  executor.execute {
   val result = if (next.firewallEnabled) RootFirewall.apply(this, next) else RootFirewall.disable()
   if (result.success) { repository.save(next); renderTile(next) }
   else {
    if (current.firewallEnabled) RootFirewall.apply(this, current) else RootFirewall.disable()
    repository.save(current); renderTile(current, true)
   }
  }
 }
 private fun renderTile(state: FirewallState, error: Boolean = false) {
  Handler(Looper.getMainLooper()).post {
   qsTile?.let { tile ->
    tile.state = if (state.firewallEnabled) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
    tile.label = if (state.firewallEnabled) "Firewall on" else "Firewall off"
    if (android.os.Build.VERSION.SDK_INT >= 29) tile.subtitle = if (error) "Root error" else state.activeProfile.name
    tile.contentDescription = if (error) "Lattice Firewall action failed" else "Lattice Firewall ${if (state.firewallEnabled) "enabled" else "disabled"}"
    tile.updateTile()
   }
  }
 }
}
