package org.example.cover;

import android.app.Activity;
import android.app.PictureInPictureParams;
import android.graphics.Color;
import android.os.Bundle;
import android.util.Rational;
import android.widget.TextView;

/** Another app's picture-in-picture window. Test only. */
public class Pip extends Activity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        TextView v = new TextView(this);
        v.setText("PIP");
        v.setBackgroundColor(Color.CYAN);
        setContentView(v);
    }

    @Override
    protected void onResume() {
        super.onResume();
        getWindow().getDecorView().postDelayed(() ->
            enterPictureInPictureMode(new PictureInPictureParams.Builder().setAspectRatio(new Rational(16, 9)).build()), 1000);
    }
}
