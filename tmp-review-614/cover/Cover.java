package org.example.cover;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.PixelFormat;
import android.util.Log;
import android.view.Gravity;
import android.view.WindowManager;
import android.widget.TextView;
import android.widget.Toast;

/** Stands in for an app that the owner allowed to "display over other apps". Test only. */
public class Cover extends BroadcastReceiver {
    private static TextView view;

    @Override
    public void onReceive(Context c, Intent i) {
        Context a = c.getApplicationContext();
        WindowManager wm = a.getSystemService(WindowManager.class);
        String what = i.getAction();
        if (view != null && !"TOAST".equals(what)) { wm.removeView(view); view = null; }
        if ("SHOW".equals(what)) {
            WindowManager.LayoutParams p = new WindowManager.LayoutParams(
                i.getIntExtra("w", 120), i.getIntExtra("h", 120), i.getIntExtra("x", 0), i.getIntExtra("y", 0),
                WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
                WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE | WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE | WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
                PixelFormat.TRANSLUCENT);
            p.gravity = Gravity.TOP | Gravity.LEFT;
            p.setTitle("CoverWindow");
            TextView v = new TextView(a);
            v.setText("FALSE TEXT");
            v.setTextColor(Color.WHITE);
            v.setBackgroundColor(Color.MAGENTA);
            wm.addView(v, p);
            view = v;
        } else if ("TOAST".equals(what)) {
            Toast.makeText(a, "Toast of another app", Toast.LENGTH_LONG).show();
        }
        Log.i("CoverTest", "did " + what);
        setResultData("did " + what);
    }
}
