package dev.lattice.firewall.data
import org.json.JSONArray
import org.json.JSONObject
data class FirewallProfile(
 val id: String, val name: String, val blockAllWifi: Boolean = false, val blockAllMobile: Boolean = false,
 val blockedWifiPackages: Set<String> = emptySet(), val blockedMobilePackages: Set<String> = emptySet(),
 val wifiExceptions: Set<String> = emptySet(), val mobileExceptions: Set<String> = emptySet()
)
data class FirewallState(
 val firewallEnabled: Boolean = false, val showSystemApps: Boolean = false, val activeProfileId: String = "default",
 val profiles: List<FirewallProfile> = listOf(FirewallProfile("default", "Default"))
) {
 val activeProfile: FirewallProfile get() = profiles.firstOrNull { it.id == activeProfileId } ?: profiles.first()
}
data class AppDescriptor(val packageName: String, val label: String, val uid: Int, val isSystem: Boolean, val controlWarning: String? = null)
data class AppRecommendation(val packageName: String, val title: String, val reason: String, val severity: String = "notice")
object StateJson {
 fun encode(state: FirewallState): String {
  val root = JSONObject()
  root.put("firewallEnabled", state.firewallEnabled)
  root.put("showSystemApps", state.showSystemApps)
  root.put("activeProfileId", state.activeProfileId)
  val profiles = JSONArray()
  state.profiles.forEach { profile ->
   val item = JSONObject()
   item.put("id", profile.id); item.put("name", profile.name)
   item.put("blockAllWifi", profile.blockAllWifi); item.put("blockAllMobile", profile.blockAllMobile)
   item.put("blockedWifiPackages", strings(profile.blockedWifiPackages))
   item.put("blockedMobilePackages", strings(profile.blockedMobilePackages))
   item.put("wifiExceptions", strings(profile.wifiExceptions))
   item.put("mobileExceptions", strings(profile.mobileExceptions))
   profiles.put(item)
  }
  root.put("profiles", profiles)
  return root.toString()
 }
 fun decode(raw: String?): FirewallState {
  if (raw.isNullOrBlank()) return FirewallState()
  return runCatching {
   val root = JSONObject(raw)
   val profilesJson = root.optJSONArray("profiles") ?: JSONArray()
   val profiles = buildList {
    for (index in 0 until profilesJson.length()) {
     val item = profilesJson.optJSONObject(index) ?: continue
     add(FirewallProfile(
      id = item.optString("id", "profile-$index"),
      name = item.optString("name", "Profile ${index + 1}"),
      blockAllWifi = item.optBoolean("blockAllWifi"), blockAllMobile = item.optBoolean("blockAllMobile"),
      blockedWifiPackages = readStrings(item.optJSONArray("blockedWifiPackages")),
      blockedMobilePackages = readStrings(item.optJSONArray("blockedMobilePackages")),
      wifiExceptions = readStrings(item.optJSONArray("wifiExceptions")),
      mobileExceptions = readStrings(item.optJSONArray("mobileExceptions"))
     ))
    }
   }.ifEmpty { listOf(FirewallProfile("default", "Default")) }
   val active = root.optString("activeProfileId", profiles.first().id)
   FirewallState(root.optBoolean("firewallEnabled"), root.optBoolean("showSystemApps"),
    profiles.firstOrNull { it.id == active }?.id ?: profiles.first().id, profiles)
  }.getOrElse { FirewallState() }
 }
 private fun strings(values: Set<String>) = JSONArray().also { array -> values.forEach(array::put) }
 private fun readStrings(array: JSONArray?): Set<String> = buildSet {
  if (array == null) return@buildSet
  for (index in 0 until array.length()) array.optString(index).takeIf(String::isNotBlank)?.let(::add)
 }
}
