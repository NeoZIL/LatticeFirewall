package dev.lattice.firewall.ui

import android.content.Context
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.Spring
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.Image
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.ArrowBack
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.SignalCellularAlt
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material.icons.rounded.WifiOff
import androidx.compose.material3.*
import androidx.compose.runtime.*
import android.content.SharedPreferences
import android.content.ComponentName
import android.service.quicksettings.TileService
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.core.graphics.drawable.toBitmap
import dev.lattice.firewall.data.*
import dev.lattice.firewall.firewall.RootFirewall
import dev.lattice.firewall.tile.FirewallTileService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.util.UUID

private enum class Page { APPS, SETTINGS, RECOMMENDED }

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun FirewallRoot() {
    val context = LocalContext.current
    val repository = remember { FirewallRepository(context) }
    val recommendations = remember { RecommendationRepository(context, repository) }
    val scope = rememberCoroutineScope()
    val snackbars = remember { SnackbarHostState() }

    var state by remember { mutableStateOf(repository.load()) }
    DisposableEffect(repository) {
        val listener = SharedPreferences.OnSharedPreferenceChangeListener { _, key ->
            if (key == FirewallRepository.KEY_STATE) state = repository.load()
        }
        repository.addStateListener(listener)
        onDispose { repository.removeStateListener(listener) }
    }
    var page by remember { mutableStateOf(Page.APPS) }
    var apps by remember { mutableStateOf(emptyList<AppDescriptor>()) }
    var allApps by remember { mutableStateOf(emptyList<AppDescriptor>()) }
    val persistMutex = remember { Mutex() }
    var mutationVersion by remember { mutableLongStateOf(0L) }
    var appSearch by remember { mutableStateOf("") }
    var recommended by remember { mutableStateOf(emptyList<AppRecommendation>()) }
    var counters by remember { mutableStateOf(emptyMap<Int, Long>()) }
    var recommendationsUpdated by remember { mutableLongStateOf(repository.recommendationsUpdatedAt()) }
    var rootMessage by remember { mutableStateOf("Checking root access…") }
    var isUpdating by remember { mutableStateOf(false) }

    fun persist(next: FirewallState) {
        state = next
        val version = ++mutationVersion
        scope.launch {
            var errorMessage: String? = null
            persistMutex.withLock {
                val previous = repository.load()
                val rulesChanged =
                    next.firewallEnabled != previous.firewallEnabled ||
                    next.activeProfileId != previous.activeProfileId ||
                    next.profiles != previous.profiles

                val result = if (!rulesChanged) {
                    null
                } else {
                    withContext(Dispatchers.IO) {
                        when {
                            next.firewallEnabled -> RootFirewall.apply(context, next)
                            previous.firewallEnabled -> RootFirewall.disable()
                            else -> null
                        }
                    }
                }

                if (result == null || result.success) {
                    val saved = withContext(Dispatchers.IO) { repository.save(next) }
                    if (saved) {
                        if (version == mutationVersion) state = next
                        runCatching {
                            TileService.requestListeningState(
                                context,
                                ComponentName(context, FirewallTileService::class.java)
                            )
                        }
                    } else if (version == mutationVersion) {
                        val restoration = if (rulesChanged) {
                            withContext(Dispatchers.IO) {
                                when {
                                    previous.firewallEnabled -> RootFirewall.apply(context, previous)
                                    next.firewallEnabled -> RootFirewall.disable()
                                    else -> null
                                }
                            }
                        } else null
                        state = previous
                        withContext(Dispatchers.IO) { repository.save(previous) }
                        errorMessage = if (restoration != null && !restoration.success) {
                            "Settings could not be saved and the previous firewall rules could not be restored."
                        } else {
                            "Settings could not be saved. Previous settings were restored."
                        }
                    }
                } else if (version == mutationVersion) {
                    val restoration = withContext(Dispatchers.IO) {
                        if (previous.firewallEnabled) RootFirewall.apply(context, previous)
                        else RootFirewall.disable()
                    }
                    state = previous
                    withContext(Dispatchers.IO) { repository.save(previous) }

                    if (!restoration.success) {
                        withContext(Dispatchers.IO) { RootFirewall.disable() }
                        val safeState = previous.copy(firewallEnabled = false)
                        state = safeState
                        withContext(Dispatchers.IO) { repository.save(safeState) }
                        errorMessage = result.message +
                            " Previous rules could not be restored; firewall is now marked off."
                    } else {
                        errorMessage = result.message
                    }
                }
            }
            errorMessage?.let { snackbars.showSnackbar(it) }
        }
    }
    LaunchedEffect(Unit) {
        val root = withContext(Dispatchers.IO) { RootFirewall.checkRoot() }
        rootMessage = if (root.success) "Root access available" else "Root access unavailable"
    }

    LaunchedEffect(state.showSystemApps) {
        val loaded = withContext(Dispatchers.IO) { AppCatalog.load(context, includeSystem = true) }
        allApps = loaded
        apps = if (state.showSystemApps) loaded else loaded.filterNot { it.isSystem }
    }

    LaunchedEffect(page) {
        if (page == Page.RECOMMENDED) {
            recommended = withContext(Dispatchers.IO) { recommendations.load() }
            recommendationsUpdated = repository.recommendationsUpdatedAt()
            if (state.firewallEnabled) {
                counters = withContext(Dispatchers.IO) { RootFirewall.readBlockedPackets().second }
            }
        }
    }

    fun toggleApp(app: AppDescriptor, wifi: Boolean) {
        if (app.controlWarning != null) return
        val p = state.activeProfile
        val updated = if (wifi) {
            if (p.blockAllWifi) p.copy(wifiExceptions = if (app.packageName in p.wifiExceptions) p.wifiExceptions - app.packageName else p.wifiExceptions + app.packageName)
            else p.copy(blockedWifiPackages = if (app.packageName in p.blockedWifiPackages) p.blockedWifiPackages - app.packageName else p.blockedWifiPackages + app.packageName)
        } else {
            if (p.blockAllMobile) p.copy(mobileExceptions = if (app.packageName in p.mobileExceptions) p.mobileExceptions - app.packageName else p.mobileExceptions + app.packageName)
            else p.copy(blockedMobilePackages = if (app.packageName in p.blockedMobilePackages) p.blockedMobilePackages - app.packageName else p.blockedMobilePackages + app.packageName)
        }
        persist(state.copy(profiles = state.profiles.map { if (it.id == p.id) updated else it }))
    }

    fun allowRecommended(packageName: String, wifi: Boolean) {
        val p = state.activeProfile
        val updated = if (wifi) {
            if (p.blockAllWifi) p.copy(wifiExceptions = p.wifiExceptions + packageName)
            else p.copy(blockedWifiPackages = p.blockedWifiPackages - packageName)
        } else {
            if (p.blockAllMobile) p.copy(mobileExceptions = p.mobileExceptions + packageName)
            else p.copy(blockedMobilePackages = p.blockedMobilePackages - packageName)
        }
        persist(state.copy(profiles = state.profiles.map { if (it.id == p.id) updated else it }))
    }

    Scaffold(
        snackbarHost = { SnackbarHost(snackbars) },
        bottomBar = {
            NavigationBar {
                NavigationBarItem(
                    selected = page == Page.APPS,
                    onClick = { page = Page.APPS },
                    icon = { Icon(Icons.Rounded.Apps, contentDescription = null) },
                    label = { Text("Apps") }
                )
                NavigationBarItem(
                    selected = page != Page.APPS,
                    onClick = { page = Page.SETTINGS },
                    icon = { Icon(Icons.Rounded.Settings, contentDescription = null) },
                    label = { Text("Settings") }
                )
            }
        }
    ) { padding ->
        Column(Modifier.fillMaxSize().padding(padding)) {
            AnimatedContent(
                targetState = page,
                transitionSpec = {
                    (slideInHorizontally(
                        initialOffsetX = { it / 12 },
                        animationSpec = spring(dampingRatio = 0.78f, stiffness = Spring.StiffnessMediumLow)
                    ) + fadeIn()) togetherWith
                    (slideOutHorizontally(
                        targetOffsetX = { -it / 18 },
                        animationSpec = spring(dampingRatio = 0.88f, stiffness = Spring.StiffnessMedium)
                    ) + fadeOut())
                },
                label = "page-transition"
            ) { target ->
                when (target) {
                    Page.APPS -> AppsPage(
                        apps = apps,
                        allApps = allApps,
                        state = state,
                        search = appSearch,
                        onSearch = { appSearch = it },
                        rootMessage = rootMessage,
                        onFirewallToggle = { persist(state.copy(firewallEnabled = it)) },
                        onToggle = ::toggleApp
                    )
                    Page.SETTINGS -> SettingsPage(
                        state = state,
                        onState = ::persist,
                        onRecommended = { page = Page.RECOMMENDED },
                        onBack = {},
                        onRootInfo = { scope.launch { snackbars.showSnackbar(rootMessage) } }
                    )
                    Page.RECOMMENDED -> RecommendedPage(
                        items = recommended,
                        apps = allApps,
                        state = state,
                        counters = counters,
                        updatedAt = recommendationsUpdated,
                        updating = isUpdating,
                        onBack = { page = Page.SETTINGS },
                        onAllowWifi = { allowRecommended(it, true) },
                        onAllowMobile = { allowRecommended(it, false) },
                        onRefreshCounters = {
                            scope.launch { counters = withContext(Dispatchers.IO) { RootFirewall.readBlockedPackets().second } }
                        },
                        onUpdate = {
                            if (!isUpdating) scope.launch {
                                isUpdating = true
                                val result = withContext(Dispatchers.IO) { recommendations.update() }
                                isUpdating = false
                                recommended = recommendations.load()
                                recommendationsUpdated = repository.recommendationsUpdatedAt()
                                snackbars.showSnackbar(result.message)
                            }
                        }
                    )
                }
            }
        }
    }
}

@Composable
private fun AppsPage(
    apps: List<AppDescriptor>,
    allApps: List<AppDescriptor>,
    state: FirewallState,
    search: String,
    onSearch: (String) -> Unit,
    rootMessage: String,
    onFirewallToggle: (Boolean) -> Unit,
    onToggle: (AppDescriptor, Boolean) -> Unit
) {
    val p = state.activeProfile
    val uidByPackage = allApps.associate { it.packageName to it.uid }
    val blockedWifiUids = if (p.blockAllWifi) {
        allApps.groupBy { it.uid }
            .filterValues { group -> group.none { it.packageName in p.wifiExceptions } }
            .keys.filter { it >= 10_000 }.toSet()
    } else {
        p.blockedWifiPackages.mapNotNull(uidByPackage::get).toSet()
    }
    val blockedMobileUids = if (p.blockAllMobile) {
        allApps.groupBy { it.uid }
            .filterValues { group -> group.none { it.packageName in p.mobileExceptions } }
            .keys.filter { it >= 10_000 }.toSet()
    } else {
        p.blockedMobilePackages.mapNotNull(uidByPackage::get).toSet()
    }
    val filtered = apps.filter { it.label.contains(search, true) || it.packageName.contains(search, true) }
    val context = LocalContext.current
    // Compose painterResource only supports vectors and raster assets. The adaptive foreground
    // is an Android ScaleDrawable, so render it through Android and cache the bitmap once.
    val launcherIcon = remember(context) {
        context.getDrawable(dev.lattice.firewall.R.drawable.lattice_launcher_foreground)
            ?.toBitmap(width = 128, height = 128)
            ?.asImageBitmap()
    }
    Column(Modifier.fillMaxSize().padding(horizontal = 16.dp)) {
        Spacer(Modifier.height(16.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("Lattice", style = MaterialTheme.typography.headlineLarge, fontWeight = FontWeight.Bold)
                Text("Per-app network access", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            if (launcherIcon != null) {
                Image(
                    bitmap = launcherIcon,
                    contentDescription = "Lattice Firewall",
                    modifier = Modifier.size(42.dp).clip(RoundedCornerShape(12.dp))
                )
            } else {
                Icon(
                    imageVector = Icons.Rounded.Shield,
                    contentDescription = "Lattice Firewall",
                    modifier = Modifier.size(42.dp).clip(RoundedCornerShape(12.dp))
                )
            }
        }
        Spacer(Modifier.height(14.dp))
        ElevatedCard(shape = RoundedCornerShape(24.dp), modifier = Modifier.fillMaxWidth()) {
            Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f).animateContentSize()) {
                    AnimatedContent(targetState = state.firewallEnabled, label = "firewall-status") { active ->
                        Text(if (active) "Firewall active" else "Firewall inactive", style = MaterialTheme.typography.titleMedium)
                    }
                    Text(rootMessage, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                Switch(checked = state.firewallEnabled, onCheckedChange = onFirewallToggle)
            }
        }
        Spacer(Modifier.height(14.dp))
        OutlinedTextField(
            value = search, onValueChange = onSearch, modifier = Modifier.fillMaxWidth(),
            placeholder = { Text("Search apps") }, singleLine = true,
            shape = RoundedCornerShape(24.dp)
        )
        Spacer(Modifier.height(12.dp))
        Spacer(Modifier.height(8.dp))
        if (filtered.isEmpty()) {
            Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) { Text("No apps found", color = MaterialTheme.colorScheme.onSurfaceVariant) }
        } else {
            LazyColumn(verticalArrangement = Arrangement.spacedBy(4.dp), contentPadding = PaddingValues(bottom = 16.dp)) {
                items(filtered, key = { it.packageName }) { app ->
                    val wifiAllowed = app.uid !in blockedWifiUids
                    val mobileAllowed = app.uid !in blockedMobileUids
                    AppRow(app, wifiAllowed, mobileAllowed, onWifi = { onToggle(app, true) }, onMobile = { onToggle(app, false) })
                }
            }
        }
    }
}

@Composable
private fun AppRow(app: AppDescriptor, wifiAllowed: Boolean, mobileAllowed: Boolean, onWifi: () -> Unit, onMobile: () -> Unit) {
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
    val wifiTint by animateColorAsState(
        targetValue = if (wifiAllowed) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
        animationSpec = spring(dampingRatio = 0.72f, stiffness = Spring.StiffnessMediumLow),
        label = "wifi-access-tint"
    )
    val mobileTint by animateColorAsState(
        targetValue = if (mobileAllowed) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
        animationSpec = spring(dampingRatio = 0.72f, stiffness = Spring.StiffnessMediumLow),
        label = "mobile-access-tint"
    )
    Row(
        Modifier.fillMaxWidth()
            .animateContentSize(spring(dampingRatio = 0.78f, stiffness = Spring.StiffnessMediumLow))
            .clip(RoundedCornerShape(20.dp))
            .padding(horizontal = 8.dp, vertical = 7.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Surface(shape = RoundedCornerShape(13.dp), color = MaterialTheme.colorScheme.surfaceContainerHigh, modifier = Modifier.size(42.dp)) {
            val appIcon = bitmap
            if (appIcon != null) Image(appIcon, contentDescription = null, modifier = Modifier.padding(6.dp))
            else Box(contentAlignment = Alignment.Center) { Text(app.label.take(1).uppercase(), style = MaterialTheme.typography.titleMedium) }
        }
        Spacer(Modifier.width(11.dp))
        Column(Modifier.weight(1f)) {
            Text(app.label, style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
            if (app.controlWarning != null) {
                Text(app.controlWarning, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.error, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }
        IconButton(onClick = onWifi, enabled = app.controlWarning == null) {
            AnimatedContent(targetState = wifiAllowed, label = "wifi-access-icon") { allowed ->
                Icon(if (allowed) Icons.Rounded.Wifi else Icons.Rounded.WifiOff, contentDescription = if (allowed) "Wi-Fi allowed" else "Wi-Fi blocked", tint = wifiTint)
            }
        }
        IconButton(onClick = onMobile, enabled = app.controlWarning == null) {
            AnimatedContent(targetState = mobileAllowed, label = "mobile-access-icon") { allowed ->
                Icon(Icons.Rounded.SignalCellularAlt, contentDescription = if (allowed) "Mobile data allowed" else "Mobile data blocked", tint = mobileTint)
            }
        }
    }
}

@Composable
private fun SettingsPage(
    state: FirewallState,
    onState: (FirewallState) -> Unit,
    onRecommended: () -> Unit,
    onBack: () -> Unit,
    onRootInfo: () -> Unit
) {
    var showProfileDialog by remember { mutableStateOf(false) }
    var newProfileName by remember { mutableStateOf("") }
    var showProfiles by remember { mutableStateOf(false) }
    val p = state.activeProfile

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp)) {
        Spacer(Modifier.height(18.dp))
        Text("Settings", style = MaterialTheme.typography.headlineLarge, fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(16.dp))
        Text("NETWORK ACCESS", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.height(8.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            GlobalBlockButton(
                modifier = Modifier.weight(1f), title = "Wi-Fi", subtitle = "Block all apps",
                icon = Icons.Rounded.Wifi, blocked = p.blockAllWifi
            ) {
                val enablingGlobalBlock = !p.blockAllWifi
                onState(state.copy(
                    firewallEnabled = state.firewallEnabled || enablingGlobalBlock,
                    profiles = state.profiles.map { if (it.id == p.id) it.copy(blockAllWifi = enablingGlobalBlock) else it }
                ))
            }
            GlobalBlockButton(
                modifier = Modifier.weight(1f), title = "Mobile data", subtitle = "Block all apps",
                icon = Icons.Rounded.SignalCellularAlt, blocked = p.blockAllMobile
            ) {
                val enablingGlobalBlock = !p.blockAllMobile
                onState(state.copy(
                    firewallEnabled = state.firewallEnabled || enablingGlobalBlock,
                    profiles = state.profiles.map { if (it.id == p.id) it.copy(blockAllMobile = enablingGlobalBlock) else it }
                ))
            }
        }
        Spacer(Modifier.height(8.dp))
        Text("Turning on a global block also enables the firewall. Individual apps can be exempted from the Apps screen.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.height(20.dp))
        Text("PROFILES", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.height(8.dp))
        ElevatedCard(shape = RoundedCornerShape(24.dp), modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.fillMaxWidth().padding(16.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Active profile", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Text(p.name, style = MaterialTheme.typography.titleLarge)
                    }
                    TextButton(onClick = { showProfiles = !showProfiles }) { Text(if (showProfiles) "Done" else "Change") }
                    IconButton(onClick = { showProfileDialog = true }) { Icon(Icons.Rounded.Add, contentDescription = "Create profile") }
                }
                if (showProfiles) {
                    state.profiles.forEach { profile ->
                        TextButton(onClick = {
                            onState(state.copy(activeProfileId = profile.id))
                            showProfiles = false
                        }, modifier = Modifier.fillMaxWidth()) {
                            Text(profile.name, modifier = Modifier.weight(1f))
                            if (profile.id == state.activeProfileId) Text("ACTIVE", color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.labelSmall)
                        }
                    }
                    if (p.id != "default" && state.profiles.size > 1) {
                        TextButton(onClick = {
                            val remaining = state.profiles.filterNot { it.id == p.id }
                            onState(state.copy(profiles = remaining, activeProfileId = remaining.first().id))
                            showProfiles = false
                        }) { Icon(Icons.Rounded.DeleteOutline, contentDescription = null); Text("Delete current profile") }
                    }
                }
                Text("Profiles save Wi-Fi and mobile-data rules independently.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        Spacer(Modifier.height(16.dp))
        ElevatedCard(shape = RoundedCornerShape(24.dp), modifier = Modifier.fillMaxWidth()) {
            Row(Modifier.fillMaxWidth().padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Show system apps", style = MaterialTheme.typography.titleMedium)
                    Text("Include system apps in the app list", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                Switch(checked = state.showSystemApps, onCheckedChange = { onState(state.copy(showSystemApps = it)) })
            }
        }
        Spacer(Modifier.height(10.dp))
        ElevatedCard(onClick = onRecommended, shape = RoundedCornerShape(24.dp), modifier = Modifier.fillMaxWidth()) {
            Row(Modifier.fillMaxWidth().padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Rounded.Info, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text("Recommended apps", style = MaterialTheme.typography.titleMedium)
                    Text("Review apps that may support other features", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
        Spacer(Modifier.height(10.dp))
        TextButton(onClick = onRootInfo) { Icon(Icons.Rounded.Shield, contentDescription = null); Spacer(Modifier.width(8.dp)); Text("Root status") }
    }

    if (showProfileDialog) {
        AlertDialog(
            onDismissRequest = { showProfileDialog = false },
            title = { Text("Create profile") },
            text = {
                OutlinedTextField(value = newProfileName, onValueChange = { newProfileName = it }, label = { Text("Profile name") }, singleLine = true)
            },
            confirmButton = {
                TextButton(onClick = {
                    val name = newProfileName.trim()
                    if (name.isNotEmpty()) {
                        val copy = p.copy(id = UUID.randomUUID().toString(), name = name)
                        onState(state.copy(profiles = state.profiles + copy, activeProfileId = copy.id))
                    }
                    newProfileName = ""
                    showProfileDialog = false
                }) { Text("Create") }
            },
            dismissButton = { TextButton(onClick = { showProfileDialog = false }) { Text("Cancel") } }
        )
    }
}

@Composable
private fun GlobalBlockButton(
    modifier: Modifier,
    title: String,
    subtitle: String,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    blocked: Boolean,
    onClick: () -> Unit
) {
    val background by animateColorAsState(
        if (blocked) MaterialTheme.colorScheme.errorContainer else MaterialTheme.colorScheme.primaryContainer,
        animationSpec = spring(dampingRatio = 0.78f),
        label = "global-block-background"
    )
    val foreground = if (blocked) MaterialTheme.colorScheme.onErrorContainer else MaterialTheme.colorScheme.onPrimaryContainer
    Surface(
        onClick = onClick,
        modifier = modifier.height(142.dp).animateContentSize(),
        shape = RoundedCornerShape(28.dp),
        color = background,
        contentColor = foreground
    ) {
        Column(Modifier.fillMaxSize().padding(15.dp), verticalArrangement = Arrangement.SpaceBetween) {
            Icon(icon, contentDescription = null, modifier = Modifier.size(30.dp))
            Column {
                Text(title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                AnimatedContent(targetState = blocked, label = "global-block-status") { isBlocked ->
                    Text(if (isBlocked) "BLOCKED" else "ALLOWED", style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.Bold)
                }
                Text(subtitle, style = MaterialTheme.typography.labelSmall)
            }
        }
    }
}

@Composable
private fun RecommendedPage(
    items: List<AppRecommendation>,
    apps: List<AppDescriptor>,
    state: FirewallState,
    counters: Map<Int, Long>,
    updatedAt: Long,
    updating: Boolean,
    onBack: () -> Unit,
    onAllowWifi: (String) -> Unit,
    onAllowMobile: (String) -> Unit,
    onRefreshCounters: () -> Unit,
    onUpdate: () -> Unit
) {
    val installed = apps.associateBy { it.packageName }
    val p = state.activeProfile
    val matched = items.filter { it.packageName in installed }
    val blockedActivity = apps.asSequence()
        .filter { (counters[it.uid] ?: 0L) > 0L }
        .distinctBy { it.uid }
        .sortedByDescending { counters[it.uid] ?: 0L }
        .take(5)
        .toList()
    Column(Modifier.fillMaxSize().padding(horizontal = 16.dp)) {
        Spacer(Modifier.height(12.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onBack) { Icon(Icons.Rounded.ArrowBack, contentDescription = "Back") }
            Text("Recommended apps", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        }
        ElevatedCard(shape = RoundedCornerShape(24.dp), modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.fillMaxWidth().padding(16.dp)) {
                Text("Smart dependency assistant", style = MaterialTheme.typography.titleMedium)
                Text("Recommendations are advisory. Blocked-packet counts show attempted traffic, not proof that an app depends on another app.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.height(8.dp))
                Text(if (updatedAt > 0) "List updated: " + java.text.DateFormat.getDateTimeInstance().format(java.util.Date(updatedAt)) else "Using bundled offline list", style = MaterialTheme.typography.labelSmall)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = onRefreshCounters, enabled = state.firewallEnabled) { Icon(Icons.Rounded.Refresh, contentDescription = null); Text("Refresh counters") }
                    FilledTonalButton(onClick = onUpdate, enabled = !updating) {
                        if (updating) CircularProgressIndicator(Modifier.size(16.dp), strokeWidth = 2.dp)
                        else Icon(Icons.Rounded.Refresh, contentDescription = null)
                        Spacer(Modifier.width(6.dp)); Text("Update list")
                    }
                }
            }
        }
        Spacer(Modifier.height(10.dp))
        LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp), contentPadding = PaddingValues(bottom = 16.dp)) {
            item(key = "blocked-activity") {
                ElevatedCard(shape = RoundedCornerShape(20.dp), modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.fillMaxWidth().padding(14.dp)) {
                        Text("Observed blocked activity", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                        if (!state.firewallEnabled) {
                            Text("Enable the firewall to collect blocked-attempt counters.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        } else if (blockedActivity.isEmpty()) {
                            Text("No blocked attempts recorded in the current rules yet.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        } else {
                            blockedActivity.forEach { app ->
                                Row(Modifier.fillMaxWidth().padding(top = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                                    Text(app.label, modifier = Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                    Text((counters[app.uid] ?: 0L).toString() + " attempts", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                }
                            }
                        }
                        Text("Counts identify the UID that attempted blocked traffic; they do not prove an app dependency.", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
            item(key = "supporting-apps-heading") {
                Text("Potential supporting apps", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            }
            items(matched, key = { it.packageName }) { rec ->
                val app = installed.getValue(rec.packageName)
                ElevatedCard(shape = RoundedCornerShape(20.dp), modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.fillMaxWidth().padding(14.dp)) {
                        Text(rec.title, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                        Text(rec.reason, style = MaterialTheme.typography.bodySmall)
                        Text("Blocked packets observed: " + (counters[app.uid] ?: 0L), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        if (app.controlWarning != null) {
                            Text(app.controlWarning, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.error)
                        }
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                            TextButton(onClick = { onAllowWifi(rec.packageName) }, enabled = app.controlWarning == null) {
                                Icon(Icons.Rounded.Wifi, contentDescription = null); Text("Allow Wi-Fi")
                            }
                            TextButton(onClick = { onAllowMobile(rec.packageName) }, enabled = app.controlWarning == null) {
                                Icon(Icons.Rounded.SignalCellularAlt, contentDescription = null); Text("Allow mobile")
                            }
                        }
                    }
                }
            }
        }
    }
}
