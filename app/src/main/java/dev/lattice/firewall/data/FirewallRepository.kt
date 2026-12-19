package dev.lattice.firewall.data
import android.content.Context
class FirewallRepository(context: Context) {
 private val preferences = context.applicationContext.getSharedPreferences("lattice-firewall", Context.MODE_PRIVATE)
 fun load(): FirewallState = StateJson.decode(preferences.getString(KEY_STATE, null))
 fun save(state: FirewallState): Boolean = preferences.edit().putString(KEY_STATE, StateJson.encode(state)).commit()
 fun addStateListener(listener: android.content.SharedPreferences.OnSharedPreferenceChangeListener) {
  preferences.registerOnSharedPreferenceChangeListener(listener)
 }
 fun removeStateListener(listener: android.content.SharedPreferences.OnSharedPreferenceChangeListener) {
  preferences.unregisterOnSharedPreferenceChangeListener(listener)
 }
 fun saveRecommendations(raw: String, updatedAt: Long) {
  preferences.edit().putString(KEY_RECOMMENDATIONS, raw).putLong(KEY_RECOMMENDATIONS_UPDATED, updatedAt).apply()
 }
 fun loadRecommendations(): String? = preferences.getString(KEY_RECOMMENDATIONS, null)
 fun recommendationsUpdatedAt(): Long = preferences.getLong(KEY_RECOMMENDATIONS_UPDATED, 0L)
 companion object {
  const val KEY_STATE = "state_json"
  const val KEY_RECOMMENDATIONS = "recommendations_json"
  const val KEY_RECOMMENDATIONS_UPDATED = "recommendations_updated"
 }
}
