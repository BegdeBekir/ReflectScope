package io.github.begdebekir.burp.reflectscope;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Pure reflection / XSS context analysis. */
public final class Reflection {
    public static final String[] PROBE = {"<", ">", "\"", "'", "`", "\\", "/", "(", ")", "{", "}", ";", "=", "-", "$"};

    private Reflection() {}

    public enum Context {
        HTML("HTML text"), ATTR_DQ("attribute (double-quoted)"), ATTR_SQ("attribute (single-quoted)"),
        ATTR_UNQUOTED("attribute (unquoted) / tag"), SCRIPT("<script> code"), SCRIPT_DQ("JS string (\")"),
        SCRIPT_SQ("JS string (')"), SCRIPT_TPL("JS template literal (`)"), COMMENT("HTML comment"),
        STYLE("<style> block"), NON_HTML("non-HTML response");

        public final String label;

        Context(String label) {
            this.label = label;
        }
    }

    public record Finding(Context context, String attribute, Set<String> survived, boolean exploitable,
                          String severity, String reason, int index) {}

    /** Header name injected by the CRLF probes; seeing it in the response proves header injection. */
    public static final String CRLF_HEADER = "X-Rs-Crlf";

    /** CRLF / response-splitting payloads: raw CRLF, bare LF, double-encoded CRLF and the UTF-8 "U+560D U+560A" truncation trick. */
    public static java.util.List<String> crlfPayloads(String canary) {
        String inj = CRLF_HEADER + ": " + canary;
        return java.util.List.of(canary + "\r\n" + inj, canary + "\n" + inj, canary + "%0d%0a" + inj, canary + "\u560d\u560a" + inj);
    }

    /** Names of response headers whose value contains the canary. headers = [name, value] pairs. */
    public static java.util.List<String> headersContaining(java.util.List<String[]> headers, String canary) {
        java.util.List<String> out = new java.util.ArrayList<>();
        for (String[] h : headers) if (h[1] != null && h[1].contains(canary) && !out.contains(h[0])) out.add(h[0]);
        return out;
    }

    /** True when the injected header shows up as a real response header carrying the canary. */
    public static boolean crlfInjected(java.util.List<String[]> headers, String canary) {
        for (String[] h : headers) if (CRLF_HEADER.equalsIgnoreCase(h[0]) && h[1] != null && h[1].contains(canary)) return true;
        return false;
    }

    /** canary + each probe char + canary, e.g. abc<abc>abc"abc... */
    public static String payload(String canary) {
        StringBuilder sb = new StringBuilder(canary);
        for (String c : PROBE) sb.append(c).append(canary);
        return sb.toString();
    }

    /** Probe characters that came back unencoded, i.e. canary+c+canary appears verbatim. */
    public static Set<String> survived(String body, String canary) {
        Set<String> out = new LinkedHashSet<>();
        for (String c : PROBE) if (body.contains(canary + c + canary)) out.add(c);
        return out;
    }

    /** One finding per distinct context in which the canary is reflected. */
    public static List<Finding> analyze(String body, String canary, boolean html) {
        List<Finding> out = new ArrayList<>();
        Set<String> surv = survived(body, canary);
        Set<String> seenCtx = new LinkedHashSet<>();
        int prevEnd = -1000;
        int count = 0;
        for (int i = body.indexOf(canary); i >= 0 && count < 400; i = body.indexOf(canary, i + canary.length()), count++) {
            boolean blockStart = i - prevEnd > 12;   // encoded chars such as &quot; or < are < 12 chars
            prevEnd = i + canary.length();
            if (!blockStart) continue;
            Context ctx = html ? context(body, i) : Context.NON_HTML;
            String attr = (ctx == Context.ATTR_DQ || ctx == Context.ATTR_SQ || ctx == Context.ATTR_UNQUOTED) ? attributeName(body, i) : "";
            if (seenCtx.add(ctx + "/" + attr)) out.add(assess(ctx, attr, surv, i));
        }
        return out;
    }

    public static Context context(String body, int idx) {
        String before = body.substring(0, idx).toLowerCase(Locale.ROOT);
        int scriptOpen = lastTagOpen(before, "<script");
        int scriptClose = before.lastIndexOf("</script");
        if (scriptOpen > scriptClose) {
            int codeStart = before.indexOf('>', scriptOpen);
            if (codeStart >= 0) return jsStringState(body.substring(codeStart + 1, idx));
        }
        int styleOpen = lastTagOpen(before, "<style");
        if (styleOpen > before.lastIndexOf("</style")) {
            int s = before.indexOf('>', styleOpen);
            if (s >= 0) return Context.STYLE;
        }
        int cOpen = before.lastIndexOf("<!--");
        if (cOpen >= 0 && cOpen > before.lastIndexOf("-->")) return Context.COMMENT;

        int lt = before.lastIndexOf('<');
        int gt = before.lastIndexOf('>');
        if (lt > gt && lt + 1 < before.length() && (Character.isLetter(before.charAt(lt + 1)))) {
            char q = 0;
            for (int k = lt; k < idx; k++) {
                char c = body.charAt(k);
                if (q == 0 && (c == '"' || c == '\'')) {
                    // only an attribute value quote if preceded by '=' (ignoring spaces)
                    int p = k - 1;
                    while (p > lt && Character.isWhitespace(body.charAt(p))) p--;
                    if (body.charAt(p) == '=') q = c;
                } else if (q != 0 && c == q) {
                    q = 0;
                }
            }
            if (q == '"') return Context.ATTR_DQ;
            if (q == '\'') return Context.ATTR_SQ;
            return Context.ATTR_UNQUOTED;
        }
        return Context.HTML;
    }

    private static int lastTagOpen(String lowerBefore, String tag) {
        int i = lowerBefore.lastIndexOf(tag);
        while (i >= 0) {
            int next = i + tag.length();
            if (next >= lowerBefore.length()) return i;
            char c = lowerBefore.charAt(next);
            if (c == '>' || Character.isWhitespace(c) || c == '/') return i;
            i = lowerBefore.lastIndexOf(tag, i - 1);
        }
        return -1;
    }

    /** Tracks JS string/template state from the script start up to the reflection point. */
    static Context jsStringState(String code) {
        char q = 0;
        boolean lineComment = false;
        boolean blockComment = false;
        for (int k = 0; k < code.length(); k++) {
            char c = code.charAt(k);
            char n = k + 1 < code.length() ? code.charAt(k + 1) : 0;
            if (lineComment) { if (c == '\n') lineComment = false; continue; }
            if (blockComment) { if (c == '*' && n == '/') { blockComment = false; k++; } continue; }
            if (q != 0) {
                if (c == '\\') { k++; continue; }
                if (c == q) q = 0;
                continue;
            }
            if (c == '/' && n == '/') { lineComment = true; k++; continue; }
            if (c == '/' && n == '*') { blockComment = true; k++; continue; }
            if (c == '"' || c == '\'' || c == '`') q = c;
        }
        if (q == '"') return Context.SCRIPT_DQ;
        if (q == '\'') return Context.SCRIPT_SQ;
        if (q == '`') return Context.SCRIPT_TPL;
        return Context.SCRIPT;
    }

    private static final Pattern ATTR = Pattern.compile("([a-zA-Z_:][-a-zA-Z0-9_:.]*)\\s*=\\s*[\"']?[^\"'=]*$");

    static String attributeName(String body, int idx) {
        int lt = body.lastIndexOf('<', idx);
        if (lt < 0) return "";
        Matcher m = ATTR.matcher(body.substring(lt, idx));
        return m.find() ? m.group(1).toLowerCase(Locale.ROOT) : "";
    }

    static boolean dangerousAttribute(String attr) {
        return attr.startsWith("on") || attr.equals("href") || attr.equals("src") || attr.equals("action")
                || attr.equals("formaction") || attr.equals("data") || attr.equals("srcdoc") || attr.equals("style");
    }

    public static Finding assess(Context ctx, String attr, Set<String> s, int index) {
        boolean lt = s.contains("<"), gt = s.contains(">"), dq = s.contains("\""), sq = s.contains("'"),
                bt = s.contains("`"), bs = s.contains("\\"), sl = s.contains("/"), par = s.contains("(") && s.contains(")");
        switch (ctx) {
            case HTML:
                if (lt && gt) return new Finding(ctx, attr, s, true, "High", "'<' and '>' are not encoded: new HTML tags can be injected.", index);
                break;
            case ATTR_DQ:
                if (dq) return new Finding(ctx, attr, s, true, "High", "'\"' is not encoded: the attribute can be closed and event handlers added.", index);
                if (dangerousAttribute(attr)) return new Finding(ctx, attr, s, true, "Medium",
                        "Reflected inside the '" + attr + "' attribute: try javascript: URLs or handler code without breaking out.", index);
                break;
            case ATTR_SQ:
                if (sq) return new Finding(ctx, attr, s, true, "High", "''' is not encoded: the attribute can be closed and event handlers added.", index);
                if (dangerousAttribute(attr)) return new Finding(ctx, attr, s, true, "Medium",
                        "Reflected inside the '" + attr + "' attribute: try javascript: URLs or handler code without breaking out.", index);
                break;
            case ATTR_UNQUOTED:
                if (lt && gt) return new Finding(ctx, attr, s, true, "High", "Unquoted attribute and '<' '>' not encoded: the tag can be closed.", index);
                return new Finding(ctx, attr, s, true, "Medium",
                        "Unquoted attribute value: a space adds new attributes (e.g. ' onfocus=alert(1) autofocus').", index);
            case SCRIPT:
                if (par || s.contains(";")) return new Finding(ctx, attr, s, true, "High", "Reflected directly in JavaScript code: arbitrary statements can be injected.", index);
                if (lt && sl && gt) return new Finding(ctx, attr, s, true, "High", "'</script>' can be injected to close the script block.", index);
                break;
            case SCRIPT_DQ:
            case SCRIPT_SQ:
            case SCRIPT_TPL:
                char need = ctx == Context.SCRIPT_DQ ? '"' : ctx == Context.SCRIPT_SQ ? '\'' : '`';
                if (s.contains(String.valueOf(need)) && !bs) return new Finding(ctx, attr, s, true, "High",
                        "The string delimiter " + need + " is not escaped: the JS string can be closed.", index);
                if (s.contains(String.valueOf(need)) && bs) return new Finding(ctx, attr, s, true, "High",
                        "Backslash is not escaped: \\" + need + " turns the escape into a literal backslash and closes the string.", index);
                if (ctx == Context.SCRIPT_TPL && s.contains("$") && s.contains("{") && s.contains("}")) return new Finding(ctx, attr, s, true, "High",
                        "'${' is not escaped inside a template literal: ${expression} executes JavaScript.", index);
                if (lt && sl && gt) return new Finding(ctx, attr, s, true, "High", "'</script>' can be injected to close the script block.", index);
                break;
            case COMMENT:
                if (lt && gt && s.contains("-")) return new Finding(ctx, attr, s, true, "Medium", "'-->' can close the HTML comment.", index);
                break;
            case STYLE:
                if (lt && sl && gt) return new Finding(ctx, attr, s, true, "High", "'</style>' can be injected to close the style block.", index);
                break;
            case NON_HTML:
                if (lt && gt) return new Finding(ctx, attr, s, false, "Low",
                        "HTML metacharacters are reflected unencoded in a non-HTML response (exploitable only if the browser renders it as HTML, e.g. missing nosniff or JSONP).", index);
                break;
            default:
                break;
        }
        return new Finding(ctx, attr, s, false, "Information", "Reflected, but the characters needed to break out of this context are encoded.", index);
    }
}
