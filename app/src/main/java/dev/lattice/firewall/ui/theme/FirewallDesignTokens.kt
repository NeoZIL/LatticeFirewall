package dev.lattice.firewall.ui.theme

import androidx.compose.ui.unit.dp

/**
 * Shared layout values for the Firewall V1 expressive UI.
 *
 * Keep these presentation-only: changing a token must never alter firewall
 * rules, persistence, or root command behaviour.
 */
internal object FirewallDesignTokens {
    val screenHorizontalPadding = 16.dp

    val appRowCornerRadius = 22.dp
    val appRowHorizontalPadding = 8.dp
    val appRowVerticalPadding = 8.dp
    val appRowSpacing = 4.dp

    val appIconSize = 48.dp
    val appIconCornerRadius = 16.dp
    val appIconContentPadding = 5.dp
    val appIconLabelSpacing = 12.dp

    val networkControlSize = 48.dp
    val networkControlCornerRadius = 16.dp
    val networkControlSpacing = 4.dp
}
