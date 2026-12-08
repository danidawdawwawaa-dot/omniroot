package dev.omniroot.manager

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import dev.omniroot.manager.core.LocalState
import java.io.File
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

/**
 * Bootloop protection, app half.
 *
 * The daemon counts boots and quarantines modules (Magisk's
 * `magisk --bootloop-protect` equivalent). Something has to start the count,
 * and the only component guaranteed to run early enough on a rooted device is a
 * receiver on BOOT_COMPLETED. It also marks the boot good once the manager has
 * been up for a while, which is what stops a device from quarantining modules
 * after a healthy reboot.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED &&
            intent.action != "android.intent.action.LOCKED_BOOT_COMPLETED"
        ) {
            return
        }
        val pending = goAsync()
        val local = LocalState(File(context.filesDir, "omniroot-state"))
        val client = OmnirootClient(local = local)
        CoroutineScope(Dispatchers.IO).launch {
            try {
                // If the daemon already tripped the guard it has quarantined the
                // suspect modules; do not undo that, it would defeat the point.
                if (!client.bootStatus().shouldQuarantine) {
                    // Healthy boot: reset the counter so the next crash starts clean.
                    client.markBootGood()
                }
            } catch (e: Exception) {
                // Daemon not up yet on early boot: the next boot will count it.
            } finally {
                pending.finish()
            }
        }
    }
}
