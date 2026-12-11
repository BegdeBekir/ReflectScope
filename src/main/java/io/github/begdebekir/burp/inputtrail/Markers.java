package io.github.begdebekir.burp.inputtrail;

import io.github.begdebekir.burp.common.Text;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Markers that InputTrail writes into inputs, and the inert character probe.
 *
 * <p>A marker is a short lower-case alphanumeric token ({@code itr} + 7 characters). It survives every common
 * encoding unchanged, so wherever it surfaces later the input can be traced back to the exact request and parameter
 * that wrote it. The optional probe is a second marker repeated around a few single characters
 * ({@code =m<m>m"m'm...}); it contains no script, tag name or event handler, only the characters whose survival decides
 * whether an output context can be broken out of.</p>
 */
public final class Markers {
    public static final String PREFIX = "itr";
    /** Every marker matches this; responses are searched with it and the hits looked up in the trail. */
    public static final Pattern TOKEN = Pattern.compile("itr[a-z][a-z0-9]{6}");
    /** Characters carried by the probe. A leading '=' tests whether a value can start a spreadsheet formula. */
    public static final String[] PROBE_CHARS = {"<", ">", "\"", "'", "`", "\\", "/", "(", ")", "{", "}", "$", ";", "-"};
    public static final String FORMULA_TRIGGERS = "=+-@\t\r";
    /** Two occurrences of a marker closer than this belong to the same rendered value (encoded chars are short). */
    static final int BLOCK_GAP = 12;

    private Markers() {}

    public static String marker() {
        return PREFIX + Text.rand(7);
    }

    public static boolean isMarker(String s) {
        return s != null && TOKEN.matcher(s).matches();
    }

    /** The inert probe value for a probe marker: {@code =m<m>m"m...}. */
    public static String probe(String m) {
        StringBuilder sb = new StringBuilder("=").append(m);
        for (String c : PROBE_CHARS) sb.append(c).append(m);
        return sb.toString();
    }

    /** Distinct marker-shaped tokens in the text, in order of first appearance (bounded). */
    public static List<String> tokens(String text) {
        Set<String> out = new LinkedHashSet<>();
        if (text == null || text.indexOf(PREFIX) < 0) return new ArrayList<>();
        Matcher m = TOKEN.matcher(text);
        while (m.find() && out.size() < 500) out.add(m.group());
        return new ArrayList<>(out);
    }

    /** Start offsets of each separately rendered copy of the marker (occurrences in one probe form one block). */
    public static List<Integer> blockStarts(String body, String marker, int max) {
        List<Integer> out = new ArrayList<>();
        if (body == null || marker == null || marker.isEmpty()) return out;
        int prevEnd = -1000;
        int seen = 0;
        for (int i = body.indexOf(marker); i >= 0 && seen < 2000 && out.size() < max; i = body.indexOf(marker, i + marker.length()), seen++) {
            if (i - prevEnd > BLOCK_GAP) out.add(i);
            prevEnd = i + marker.length();
        }
        return out;
    }

    /** Probe characters that came back unencoded inside one rendered copy of the probe, starting at {@code start}. */
    public static Set<String> survived(String body, String marker, int start) {
        Set<String> out = new LinkedHashSet<>();
        if (body == null || marker == null) return out;
        int end = Math.min(body.length(), start + probe(marker).length() * 4);
        String w = body.substring(Math.max(0, start), end);
        for (String c : PROBE_CHARS) if (w.contains(marker + c + marker)) out.add(c);
        return out;
    }

    public static String describe(Set<String> survived) {
        if (survived == null) return "untested";
        if (survived.isEmpty()) return "none";
        return String.join(" ", survived);
    }
}
