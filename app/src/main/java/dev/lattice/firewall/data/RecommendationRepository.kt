package dev.lattice.firewall.data
import android.content.Context
import dev.lattice.firewall.BuildConfig
import org.json.JSONArray
import java.net.HttpURLConnection
import java.net.URL
class RecommendationRepository(private val context: Context, private val store: FirewallRepository) {
 fun load(): List<AppRecommendation> {
  val bundled = context.assets.open("recommended_apps.json").bufferedReader().use { it.readText() }
  val cached = store.loadRecommendations()
  return if (cached.isNullOrBlank()) {
   parse(bundled)
  } else {
   runCatching { parse(cached) }.getOrElse { parse(bundled) }
  }
 }
 fun update(): UpdateResult {
  val endpoint = BuildConfig.RECOMMENDATIONS_URL.trim()
  if (endpoint.isBlank()) return UpdateResult(false, "Online list URL is not configured in Gradle yet.")
  var connection: HttpURLConnection? = null
  return try {
   connection = (URL(endpoint).openConnection() as HttpURLConnection).apply {
    connectTimeout = 8000; readTimeout = 8000; requestMethod = "GET"
    setRequestProperty("Accept", "application/json")
   }
   val code = connection.responseCode
   if (code !in 200..299) return UpdateResult(false, "Update server returned HTTP $code.")
   val body = connection.inputStream.bufferedReader().use { it.readText() }
   parse(body)
   store.saveRecommendations(body, System.currentTimeMillis())
   UpdateResult(true, "Recommendations updated.")
  } catch (error: Exception) {
   UpdateResult(false, error.message ?: "Could not update recommendations.")
  } finally { connection?.disconnect() }
 }
 private fun parse(raw: String): List<AppRecommendation> {
  val array = JSONArray(raw)
  return buildList {
   for (index in 0 until array.length()) {
    val item = array.optJSONObject(index) ?: continue
    val packageName = item.optString("packageName").trim()
    if (packageName.isBlank()) continue
    add(AppRecommendation(packageName, item.optString("title", packageName),
     item.optString("reason", "This app may be used by other services."), item.optString("severity", "notice")))
   }
  }
 }
}
data class UpdateResult(val updated: Boolean, val message: String)
