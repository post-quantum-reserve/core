package org.continuon.aegis

import android.app.AlarmManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.net.Uri
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import org.json.JSONObject

/**
 * Timed-hold reminders (§5.6): when the hold starts, about an hour later, and
 * a few hours before release. Each repeats the payee name, the full address
 * in groups of four and the amount, with a Cancel payment button that needs
 * no unlock. Alarms are rescheduled from the sealed ledger after a reboot or
 * an app update, so the reminders survive both; the hold itself lives in the
 * ledger and the release check, not in these alarms.
 *
 * They run on the time since the phone started, as the wait does (§3.1), so
 * setting the phone clock moves none of them. That time starts over with the
 * phone, so an hourly alarm saves how much of it has been counted.
 */
object Reminders {
    internal const val CHANNEL = "holds"
    const val ACTION_REMIND = "org.continuon.aegis.REMIND"
    const val ACTION_CANCEL = "org.continuon.aegis.CANCEL"
    const val ACTION_COUNT = "org.continuon.aegis.COUNT"
    const val EXTRA_TXID = "txid"
    private const val HOUR = 3600L
    // Notifications are told apart by their tag (the full txid), never a hash.
    const val NOTIFICATION = 1

    // The intent data carries the full txid, so PendingIntents for different
    // payments never match each other, whatever their request codes.
    private fun key(txid: String, slot: String): Uri = Uri.fromParts("aegis-hold", txid, slot)

    /** Whether Android shows this app's reminders: the permission, the app's
     * own switch, and the switch of the reminders' channel once it exists. */
    fun on(context: Context): Boolean {
        val nm = context.getSystemService(NotificationManager::class.java)!!
        return nm.areNotificationsEnabled() && nm.getNotificationChannel(CHANNEL)?.importance != NotificationManager.IMPORTANCE_NONE
    }

    /** Schedule every reminder still ahead for every held payment, and the
     * next save of the count. Called whenever something begins to wait. */
    fun scheduleAll(context: Context) {
        if (!Aegis.init(context)) return
        // An error view (no handle, internal error) schedules nothing.
        val view = Aegis.view()
        val approvals = view.optJSONArray("approvals") ?: return
        if (!view.isNull("timer")) scheduleCount(context, view.getString("timer") == "wait")
        for (i in 0 until approvals.length()) {
            val a = approvals.getJSONObject(i)
            if (a.getString("status") != "held") continue
            if (a.isNull("left")) continue // its payment cannot be read, so it can only be cancelled
            val left = a.getLong("left")
            listOf(HOUR - a.getLong("waited"), left - 3 * HOUR, left).forEachIndexed { n, t ->
                if (t > 0) schedule(context, a.getString("txid"), n, t)
            }
        }
    }

    /** On the next full hour of the phone's running time, so that scheduling it
     * again never puts it off. Only a wait of a day or so wakes the phone for it. */
    private fun scheduleCount(context: Context, wake: Boolean) {
        val am = context.getSystemService(AlarmManager::class.java)!!
        val pi = PendingIntent.getBroadcast(
            context, 0, Intent(context, HoldReceiver::class.java).setAction(ACTION_COUNT),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        am.setAndAllowWhileIdle(
            if (wake) AlarmManager.ELAPSED_REALTIME_WAKEUP else AlarmManager.ELAPSED_REALTIME,
            (Aegis.uptime() / HOUR + 1) * HOUR * 1000, pi,
        )
    }

    /** Remind of [txid] in [secs] seconds. */
    private fun schedule(context: Context, txid: String, n: Int, secs: Long) {
        val am = context.getSystemService(AlarmManager::class.java)!!
        val pi = PendingIntent.getBroadcast(
            context,
            n,
            Intent(context, HoldReceiver::class.java).setAction(ACTION_REMIND).setData(key(txid, "remind$n"))
                .putExtra(EXTRA_TXID, txid),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        // Inexact is enough for "about an hour"; it needs no exact-alarm permission.
        am.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, (Aegis.uptime() + secs) * 1000, pi)
    }

    /** Post the reminder for a held payment now (also called at Confirm). */
    fun notify(context: Context, txid: String) {
        if (!Aegis.init(context)) return
        val a = findApproval(txid) ?: return
        if (a.getString("status") != "held") return
        val nm = context.getSystemService(NotificationManager::class.java)!!
        nm.createNotificationChannel(NotificationChannel(CHANNEL, "Held payments", NotificationManager.IMPORTANCE_HIGH))
        val brief = a.optJSONArray("brief")
        val lines = StringBuilder()
        if (brief != null) for (i in 0 until brief.length()) {
            val b = brief.getJSONObject(i)
            lines.append("${b.getString("name")}: ${b.getLong("sats")} sats to ${b.getString("address")}\n")
        }
        lines.append("On hold until at least ${Ui.time(a.getLong("release_at"))}. Scammers often push for urgent payments. If anyone is rushing you, cancel.")
        val cancel = PendingIntent.getBroadcast(
            context,
            0,
            Intent(context, HoldReceiver::class.java).setAction(ACTION_CANCEL).setData(key(txid, "cancel"))
                .putExtra(EXTRA_TXID, txid),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val open = PendingIntent.getActivity(
            context, 0, Intent(context, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE,
        )
        val n = Notification.Builder(context, CHANNEL)
            .setSmallIcon(android.R.drawable.ic_lock_idle_alarm)
            .setContentTitle("Payment on hold")
            .setStyle(Notification.BigTextStyle().bigText(lines))
            .setContentText(lines.lineSequence().firstOrNull() ?: "")
            .setContentIntent(open)
            .addAction(Notification.Action.Builder(null as android.graphics.drawable.Icon?, "Cancel payment", cancel).build())
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .build()
        nm.notify(txid, NOTIFICATION, n)
    }

    /** Remove the hold notification once the payment is no longer held. */
    fun dismiss(context: Context, txid: String) {
        context.getSystemService(NotificationManager::class.java)?.cancel(txid, NOTIFICATION)
    }

    fun findApproval(txid: String): JSONObject? {
        val approvals = Aegis.view().optJSONArray("approvals") ?: return null
        return (0 until approvals.length()).map { approvals.getJSONObject(it) }.firstOrNull { it.getString("txid") == txid }
    }
}

/** Reminder alarms, the notification's Cancel button, and reboot rescheduling. */
class HoldReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val txid = intent.getStringExtra(Reminders.EXTRA_TXID)
        when (intent.action) {
            Reminders.ACTION_REMIND -> if (txid != null) Reminders.notify(context, txid)
            Reminders.ACTION_COUNT -> if (Aegis.init(context)) {
                // A failed save is tried again in an hour. It only makes a wait longer.
                Aegis.saveTimer()
                Reminders.scheduleAll(context)
            }
            Reminders.ACTION_CANCEL -> if (txid != null && Aegis.init(context)) {
                // Cancelling only makes things safer, so it needs no unlock (§5.6).
                val r = Aegis.ledger { h, s -> Native.appCancel(h, s, txid, Aegis.now()) }
                val nm = context.getSystemService(NotificationManager::class.java)!!
                if (r.optString("result") == "ok") {
                    nm.cancel(txid, Reminders.NOTIFICATION)
                } else {
                    val message = r.optString("error", "Open Aegis to check the payment.")
                    val warning = Notification.Builder(context, Reminders.CHANNEL)
                        .setSmallIcon(android.R.drawable.ic_dialog_alert)
                        .setContentTitle("Payment was not cancelled")
                        .setContentText(message)
                        .setStyle(Notification.BigTextStyle().bigText(message))
                        .setVisibility(Notification.VISIBILITY_PRIVATE)
                        .build()
                    nm.notify(txid, Reminders.NOTIFICATION, warning)
                }
            }
            Intent.ACTION_BOOT_COMPLETED, Intent.ACTION_MY_PACKAGE_REPLACED -> Reminders.scheduleAll(context)
        }
    }
}
