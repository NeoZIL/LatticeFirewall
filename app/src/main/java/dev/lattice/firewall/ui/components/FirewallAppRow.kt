package dev.lattice.firewall.ui.components

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.spring
import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.Icon
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.unit.dp
import androidx.core.graphics.drawable.toBitmap
import dev.lattice.firewall.data.AppDescriptor
import dev.lattice.firewall.ui.theme.FirewallDesignTokens
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.SignalCellularAlt
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material.icons.rounded.WifiOff
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

@Composable
internal fun FirewallAppRow(
    app: AppDescriptor,
    wifiAllowed: Boolean,
    mobileAllowed: Boolean,
    onWifi: () -> Unit,
    onMobile: () -> Unit
) {
    val context = LocalContext.current
    val bitmap by produceState<androidx.compose.ui.graphics.ImageBitmap?>(
        initialValue = null,
        key1 = app.packageName
    ) {
        value = withContext(Dispatchers.IO) {
            runCatching {
                context.packageManager.getApplicationIcon(app.packageName)
                    .toBitmap(width = 96, height = 96)
                    .asImageBitmap()
            }.getOrNull()
        }
    }

    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .animateContentSize(
                spring(
                    dampingRatio = 0.78f,
                    stiffness = Spring.StiffnessMediumLow
                )
            ),
        shape = RoundedCornerShape(FirewallDesignTokens.appRowCornerRadius),
        color = MaterialTheme.colorScheme.surfaceContainer
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(
                    horizontal = FirewallDesignTokens.appRowHorizontalPadding,
                    vertical = FirewallDesignTokens.appRowVerticalPadding
                ),
            verticalAlignment = Alignment.CenterVertically
        ) {
        Surface(
            shape = RoundedCornerShape(FirewallDesignTokens.appIconCornerRadius),
            color = MaterialTheme.colorScheme.surfaceContainerHigh,
            modifier = Modifier.size(FirewallDesignTokens.appIconSize)
        ) {
            val appIcon = bitmap
            if (appIcon != null) {
                Image(
                    bitmap = appIcon,
                    contentDescription = null,
                    modifier = Modifier.padding(FirewallDesignTokens.appIconContentPadding)
                )
            } else {
                Box(contentAlignment = Alignment.Center) {
                    Text(
                        app.label.take(1).uppercase(),
                        style = MaterialTheme.typography.titleMedium
                    )
                }
            }
        }

        Spacer(Modifier.width(FirewallDesignTokens.appIconLabelSpacing))

        Column(Modifier.weight(1f)) {
            Text(
                text = app.label,
                style = MaterialTheme.typography.titleSmall,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            if (app.controlWarning != null) {
                Text(
                    text = app.controlWarning,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.error,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }

        Spacer(Modifier.width(FirewallDesignTokens.networkControlSpacing))
        NetworkAccessControl(
            allowed = wifiAllowed,
            enabled = app.controlWarning == null,
            contentDescription = "Wi-Fi",
            stateDescription = if (wifiAllowed) "Allowed" else "Blocked",
            onClick = onWifi,
            icon = { allowed ->
                Icon(
                    imageVector = if (allowed) Icons.Rounded.Wifi else Icons.Rounded.WifiOff,
                    contentDescription = null,
                    modifier = Modifier.size(26.dp)
                )
            }
        )

        Spacer(Modifier.width(FirewallDesignTokens.networkControlSpacing))
        NetworkAccessControl(
            allowed = mobileAllowed,
            enabled = app.controlWarning == null,
            contentDescription = "Mobile data",
            stateDescription = if (mobileAllowed) "Allowed" else "Blocked",
            onClick = onMobile,
            icon = { _ ->
                Icon(
                    imageVector = Icons.Rounded.SignalCellularAlt,
                    contentDescription = null,
                    modifier = Modifier.size(26.dp)
                )
            }
        )
        }
    }
}

@Composable
private fun NetworkAccessControl(
    allowed: Boolean,
    enabled: Boolean,
    contentDescription: String,
    stateDescription: String,
    onClick: () -> Unit,
    icon: @Composable (Boolean) -> Unit
) {
    val colorScheme = MaterialTheme.colorScheme
    val containerTarget = when {
        !enabled -> colorScheme.surfaceContainerLow
        allowed -> colorScheme.primaryContainer
        else -> colorScheme.errorContainer
    }
    val contentTarget = when {
        !enabled -> colorScheme.onSurface.copy(alpha = 0.38f)
        allowed -> colorScheme.onPrimaryContainer
        else -> colorScheme.onErrorContainer
    }
    val container by animateColorAsState(
        targetValue = containerTarget,
        animationSpec = spring(
            dampingRatio = 0.78f,
            stiffness = Spring.StiffnessMediumLow
        ),
        label = "network-control-container"
    )
    val content by animateColorAsState(
        targetValue = contentTarget,
        animationSpec = spring(
            dampingRatio = 0.78f,
            stiffness = Spring.StiffnessMediumLow
        ),
        label = "network-control-content"
    )

    Surface(
        onClick = onClick,
        enabled = enabled,
        modifier = Modifier
            .size(FirewallDesignTokens.networkControlSize)
            .semantics {
                this.contentDescription = contentDescription
                this.stateDescription = stateDescription
                role = Role.Button
            },
        shape = RoundedCornerShape(FirewallDesignTokens.networkControlCornerRadius),
        color = container,
        contentColor = content
    ) {
        Box(
            modifier = Modifier.size(FirewallDesignTokens.networkControlSize),
            contentAlignment = Alignment.Center
        ) {
            AnimatedContent(
                targetState = allowed,
                label = "network-access-icon"
            ) { targetAllowed ->
                Box(contentAlignment = Alignment.Center) {
                    icon(targetAllowed)
                }
            }
        }
    }
}
