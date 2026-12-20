// Copied next to MainActivity.kt in android.yml.
package ai.securevault.salvage

import android.app.Activity
import android.net.Uri
import android.provider.OpenableColumns
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin

@InvokeArg
class NameArgs {
  lateinit var uri: String
}

// The name of a file the user picked: its content:// link often does not contain it.
@TauriPlugin
class NamesPlugin(private val activity: Activity) : Plugin(activity) {
  @Command
  fun fileName(invoke: Invoke) {
    val uri = Uri.parse(invoke.parseArgs(NameArgs::class.java).uri)
    val name = try {
      activity.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
        ?.use { if (it.moveToFirst()) it.getString(0) else null }
    } catch (e: Exception) {
      null // the app that holds the file does not say
    }
    invoke.resolve(JSObject().apply { put("name", name ?: "") })
  }
}
