package org.example.sunrise;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.res.Configuration;
import android.content.res.Resources;
import android.os.Bundle;
import android.os.LocaleList;
import android.util.Base64;
import java.nio.charset.StandardCharsets;

public final class Selection extends Instrumentation {
    private String[] queries;

    @Override public void onCreate(Bundle args) {
        queries = args.getString("queries").split(":");
        start();
    }

    private String lookup(Resources res, String key) {
        int id = res.getIdentifier(key, "string", "org.example.sunrise");
        String text = res.getString(id);
        return Base64.encodeToString(text.getBytes(StandardCharsets.UTF_8), Base64.NO_WRAP);
    }

    @Override public void onStart() {
        Bundle results = new Bundle();
        for (int i = 0; i < queries.length; ++i) {
            Configuration config = new Configuration();
            config.setLocales(LocaleList.forLanguageTags(queries[i]));
            Resources res = getTargetContext().createConfigurationContext(config).getResources();
            String seen = res.getConfiguration().getLocales().toLanguageTags();
            results.putString("choice" + i, queries[i] + " " + seen + " " + lookup(res, "phrase") +
                " " + lookup(res, "shared") + " " + lookup(res, "fallback_00"));
        }
        finish(Activity.RESULT_OK, results);
    }
}
