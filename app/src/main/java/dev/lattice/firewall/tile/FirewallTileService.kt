package dev.lattice.firewall.tile

import android.os.Handler
import android.os.Looper
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import dev.lattice.firewall.data.FirewallRepository
import dev.lattice.firewall.data.FirewallState
import dev.lattice.firewall.firewall.RootFirewall
import java.util.concurrent.Executors

class FirewallTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        renderTile(FirewallRepository(this).load())
    }

    override fun onClick() {
        super.onClick()

        val repository = FirewallRepository(applicationContext)
        val current = repository.load()
        val next = current.copy(firewallEnabled = !current.firewallEnabled)

        // Keep the tile's normal active/inactive appearance while the root
        // command runs. "Unavailable" made the tile look broken on some panels.
        renderTile(current, applying = true)

        EXECUTOR.execute {
            val result = if (next.firewallEnabled) {
                RootFirewall.apply(applicationContext, next)
            } else {
                RootFirewall.disable()
            }

            val saved = result.success && repository.save(next)
            if (saved) {
                renderTile(next)
            } else {
                val restored = if (current.firewallEnabled) {
                    RootFirewall.apply(applicationContext, current)
                } else {
                    RootFirewall.disable()
                }
                repository.save(current)
                renderTile(current, error = !restored.success || !result.success)
            }
        }
    }

    private fun renderTile(
        state: FirewallState,
        applying: Boolean = false,
        error: Boolean = false
    ) {
        Handler(Looper.getMainLooper()).post {
            val tile = qsTile ?: return@post
            tile.state = if (state.firewallEnabled) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
            tile.label = "Lattice Firewall"
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                tile.subtitle = when {
                    applying -> "Applying…"
                    error -> "Action failed"
                    state.firewallEnabled -> "On"
                    else -> "Off"
                }
            }
            tile.contentDescription = when {
                applying -> "Lattice Firewall is applying its rules"
                error -> "Lattice Firewall action failed; open the app to check status"
                state.firewallEnabled -> "Lattice Firewall enabled"
                else -> "Lattice Firewall disabled"
            }
            tile.updateTile()
        }
    }

    companion object {
        private val EXECUTOR = Executors.newSingleThreadExecutor()
    }
}
