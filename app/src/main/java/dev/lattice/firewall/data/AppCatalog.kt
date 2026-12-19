package dev.lattice.firewall.data
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
object AppCatalog {
 fun load(context: Context, includeSystem: Boolean): List<AppDescriptor> {
  val pm = context.packageManager
  val packages = if (Build.VERSION.SDK_INT >= 33) pm.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0L)) else {
   @Suppress("DEPRECATION")
   pm.getInstalledApplications(0)
  }
  return packages.asSequence().filter { it.packageName != context.packageName }
   .map { info ->
    val isSystem = info.flags and ApplicationInfo.FLAG_SYSTEM != 0
    val label = runCatching { pm.getApplicationLabel(info).toString() }.getOrDefault(info.packageName)
    AppDescriptor(info.packageName, label, info.uid, isSystem)
   }.distinctBy { it.packageName }.let { entries ->
    val uidCounts = entries.groupingBy { it.uid }.eachCount()
    entries.map { app ->
     val issue = when {
      app.uid < 10_000 -> "Core Android UID — cannot isolate safely"
      (uidCounts[app.uid] ?: 0) > 1 -> "Shares a UID — packages are not independently controllable"
      else -> null
     }
     app.copy(controlWarning = issue)
    }
   }.filter { includeSystem || !it.isSystem }
   .sortedWith(compareBy(String.CASE_INSENSITIVE_ORDER) { it.label }).toList()
 }
 fun packageUidMap(context: Context): Map<String, Int> = load(context, true).associate { it.packageName to it.uid }
}
