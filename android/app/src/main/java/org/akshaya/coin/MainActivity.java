package org.akshaya.coin;

import android.os.Bundle;
import android.widget.Button;
import android.widget.TextView;

import androidx.appcompat.app.AppCompatActivity;

import com.chaquo.python.PyException;
import com.chaquo.python.PyObject;
import com.chaquo.python.Python;
import com.chaquo.python.android.AndroidPlatform;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class MainActivity extends AppCompatActivity {
    private final ExecutorService work = Executors.newSingleThreadExecutor();
    private TextView status;
    private TextView result;
    private Button checkButton;
    private Button scheduleButton;
    private Button mineButton;
    private PyObject api;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);
        status = findViewById(R.id.status);
        result = findViewById(R.id.result);
        checkButton = findViewById(R.id.check_button);
        scheduleButton = findViewById(R.id.schedule_button);
        mineButton = findViewById(R.id.mine_button);

        if (!Python.isStarted()) {
            Python.start(new AndroidPlatform(this));
        }
        api = Python.getInstance().getModule("akshaya_app");

        checkButton.setOnClickListener(v -> runCall("Checking the published record…", () ->
                api.callAttr("check_published", publishedDir().getAbsolutePath()).toString()));
        scheduleButton.setOnClickListener(v -> runCall("Reading the supply schedule…", () ->
                api.callAttr("supply_schedule").toString()));
        mineButton.setOnClickListener(v -> runCall("Mining one block on this phone…", () -> {
            File phone = new File(getFilesDir(), "phone");
            if (!phone.exists() && !phone.mkdirs()) {
                throw new IOException("could not create the phone chain folder");
            }
            return api.callAttr("mine_on_phone", phone.getAbsolutePath()).toString();
        }));
    }

    private File publishedDir() throws IOException {
        File dir = new File(getFilesDir(), "published");
        File marker = new File(dir, "dilithium.pub");
        if (marker.exists()) {
            return dir;
        }
        if (!dir.exists() && !dir.mkdirs()) {
            throw new IOException("could not create the published record folder");
        }
        String[] names = getAssets().list("published");
        if (names == null) {
            throw new IOException("the published record is missing from the app");
        }
        for (String name : names) {
            try (InputStream in = getAssets().open("published/" + name);
                 FileOutputStream out = new FileOutputStream(new File(dir, name))) {
                byte[] buffer = new byte[8192];
                int read;
                while ((read = in.read(buffer)) != -1) {
                    out.write(buffer, 0, read);
                }
            }
        }
        return dir;
    }

    private void runCall(String label, Call call) {
        setBusy(true, label);
        work.execute(() -> {
            String text;
            try {
                text = call.run();
            } catch (PyException | IOException e) {
                text = e.getMessage() == null ? e.toString() : e.getMessage();
            }
            String shown = text;
            runOnUiThread(() -> {
                result.setText(shown);
                setBusy(false, getString(R.string.ready));
            });
        });
    }

    private void setBusy(boolean busy, String label) {
        status.setText(label);
        checkButton.setEnabled(!busy);
        scheduleButton.setEnabled(!busy);
        mineButton.setEnabled(!busy);
    }

    @Override
    protected void onDestroy() {
        work.shutdown();
        super.onDestroy();
    }

    private interface Call {
        String run() throws IOException;
    }
}
