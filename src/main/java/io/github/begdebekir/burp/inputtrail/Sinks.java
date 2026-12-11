package io.github.begdebekir.burp.inputtrail;

import io.github.begdebekir.burp.common.MiniJson;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Output-context classification and exploitability verdicts for a marker found at a sink. Pure logic, no Burp types.
 * The HTML / JavaScript context detection is adapted from ReflectScope; CSV cell analysis is new.
 */
public final class Sinks {
    private Sinks() {}

    /** What kind of document the sink response is. */
    public enum Kind { HTML, SCRIPT, JSON, CSV, TEXT }

    public enum Ctx {
        HTML_TEXT("HTML body"), ATTR_DQ("HTML attribute (double-quoted)"), ATTR_SQ("HTML attribute (single-quoted)"),
        ATTR_UNQUOTED("HTML attribute (unquoted) / tag"), SCRIPT("JavaScript code"), SCRIPT_DQ("JavaScript string (\")"),
        SCRIPT_SQ("JavaScript string (')"), SCRIPT_TPL("JavaScript template literal (`)"), COMMENT("HTML comment"),
        STYLE("<style> block"), JSON("JSON value"), CSV_CELL("CSV / spreadsheet cell"), HEADER("HTTP response header"),
        TEXT("other text response");

        public final String label;

        Ctx(String label) { this.label = label; }
    }

    public enum Verdict {
        STORED_XSS("STORED XSS", true),
        POSSIBLE_XSS("POSSIBLE STORED XSS", true),
        CSV_INJECTION("CSV INJECTION", true),
        UNTESTED("SINK (characters untested)", false),
        NEUTRALISED("SINK (encoded / neutralised)", false),
        BENIGN("SINK (no breakout context)", false);

        public final String label;
        public final boolean finding;

        Verdict(String label, boolean finding) { this.label = label; this.finding = finding; }
    }

    /** One sink occurrence: context, attribute / column / header name, characters that survived (null = untested). */
    public record Assessment(Ctx ctx, String detail, Set<String> survived, Verdict verdict, String severity,
                             String needs, String reason, boolean fromProbe) {
        public String key() { return ctx.name() + "/" + detail; }
        public String contextLabel() { return detail == null || detail.isEmpty() ? ctx.label : ctx.label + " · " + detail; }
    }

    // ------------------------------------------------------------------ document kind

    public static Kind kind(String contentType, String disposition, String path, String body) {
        String ct = contentType == null ? "" : contentType.toLowerCase(Locale.ROOT);
        String cd = disposition == null ? "" : disposition.toLowerCase(Locale.ROOT);
        String p = path == null ? "" : path.toLowerCase(Locale.ROOT);
        int q = p.indexOf('?');
        if (q >= 0) p = p.substring(0, q);
        if (ct.contains("csv") || ct.contains("tab-separated") || ct.contains("ms-excel")
                || cd.matches("(?s).*filename\\*?=[^;]*\\.(csv|tsv)\"?\\s*(;.*)?$")) return Kind.CSV;
        if (ct.contains("json")) return Kind.JSON;
        if (ct.contains("javascript") || ct.contains("ecmascript")) return Kind.SCRIPT;
        if (ct.contains("html")) return Kind.HTML;
        if ((p.endsWith(".csv") || p.endsWith(".tsv")) && !ct.contains("xml")) return Kind.CSV;
        String b = body == null ? "" : body.stripLeading();
        if (ct.isEmpty() || ct.contains("text/plain")) {
            if ((b.startsWith("{") || b.startsWith("[")) && MiniJson.tryParse(b) != null) return Kind.JSON;
            if (ct.isEmpty()) {
                String lb = b.toLowerCase(Locale.ROOT);
                if (lb.startsWith("<!doctype html") || lb.contains("<html") || lb.contains("<body")) return Kind.HTML;
            }
        }
        return Kind.TEXT;
    }

    // ------------------------------------------------------------------ analysis

    /**
     * Every distinct output context in which the plain marker and/or the probe marker appear in the body. When the probe
     * is present in a context its surviving characters decide the verdict; a context seen only with the plain marker is
     * reported as untested.
     */
    public static List<Assessment> analyze(Kind kind, String body, String marker, String probe) {
        Map<String, Assessment> out = new LinkedHashMap<>();
        if (probe != null) {
            for (int i : Markers.blockStarts(body, probe, 20)) {
                Assessment a = assessAt(kind, body, i, probe, true);
                out.putIfAbsent(a.key(), a);
            }
        }
        if (marker != null) {
            for (int i : Markers.blockStarts(body, marker, 20)) {
                Assessment a = assessAt(kind, body, i, marker, false);
                out.putIfAbsent(a.key(), a);
            }
        }
        return new ArrayList<>(out.values());
    }

    static Assessment assessAt(Kind kind, String body, int idx, String marker, boolean probe) {
        switch (kind) {
            case CSV: {
                CsvCell c = csvCell(body, idx);
                return assessCsv(c, marker, probe);
            }
            case JSON: {
                Set<String> s = probe ? Markers.survived(body, marker, idx) : null;
                return new Assessment(Ctx.JSON, "", s, s == null ? Verdict.UNTESTED : Verdict.BENIGN, "Information",
                        "a DOM sink in the client code that consumes this JSON",
                        "Stored value returned in a JSON API response: exploitable only if client-side code inserts it into the page unsafely "
                                + "(look for innerHTML / jQuery html() in the page that reads this API).", probe);
            }
            case TEXT: {
                Set<String> s = probe ? Markers.survived(body, marker, idx) : null;
                return new Assessment(Ctx.TEXT, "", s, s == null ? Verdict.UNTESTED : Verdict.BENIGN, "Information",
                        "< > and a response rendered as HTML",
                        "Stored value shown in a non-HTML response (exploitable only if a browser renders it as HTML).", probe);
            }
            case SCRIPT: {
                Ctx ctx = jsStringState(body.substring(0, idx));
                Set<String> s = probe ? Markers.survived(body, marker, idx) : null;
                return assessMarkup(ctx, "", s, probe);
            }
            default: {
                Ctx ctx = htmlContext(body, idx);
                String attr = (ctx == Ctx.ATTR_DQ || ctx == Ctx.ATTR_SQ || ctx == Ctx.ATTR_UNQUOTED) ? attributeName(body, idx) : "";
                Set<String> s = probe ? Markers.survived(body, marker, idx) : null;
                return assessMarkup(ctx, attr, s, probe);
            }
        }
    }

    /** Header sink: the stored value is placed in a response header. */
    public static Assessment header(String name, String value, String marker, boolean probe) {
        Set<String> s = probe ? Markers.survived(value, marker, Math.max(0, value.indexOf(marker))) : null;
        return new Assessment(Ctx.HEADER, name, s, s == null ? Verdict.UNTESTED : Verdict.BENIGN, "Information", "CR LF",
                "Stored value placed in the response header '" + name + "': check whether it can carry CR/LF or "
                        + "change a redirect / cookie.", probe);
    }

    // ------------------------------------------------------------------ verdicts for HTML / JS contexts

    static String needs(Ctx ctx, String attr) {
        return switch (ctx) {
            case HTML_TEXT -> "< >";
            case ATTR_DQ -> dangerousAttribute(attr) ? "\" (or a javascript: URL / handler code in " + attr + ")" : "\"";
            case ATTR_SQ -> dangerousAttribute(attr) ? "' (or a javascript: URL / handler code in " + attr + ")" : "'";
            case ATTR_UNQUOTED -> "space or >";
            case SCRIPT -> "( ) or ;";
            case SCRIPT_DQ -> "\" or \\ or </script>";
            case SCRIPT_SQ -> "' or \\ or </script>";
            case SCRIPT_TPL -> "` or ${ } or </script>";
            case COMMENT -> "-->";
            case STYLE -> "</style>";
            case JSON -> "a DOM sink in client code";
            case CSV_CELL -> "a leading = + - @";
            case HEADER -> "CR LF";
            default -> "< >";
        };
    }

    static Assessment assessMarkup(Ctx ctx, String attr, Set<String> s, boolean probe) {
        String needs = needs(ctx, attr);
        if (s == null) {
            return new Assessment(ctx, attr, null, Verdict.UNTESTED, "Information", needs,
                    "The stored value is rendered here; enable the character probe to test whether " + needs + " survive.", probe);
        }
        boolean lt = s.contains("<"), gt = s.contains(">"), dq = s.contains("\""), sq = s.contains("'"),
                bs = s.contains("\\"), sl = s.contains("/"), par = s.contains("(") && s.contains(")");
        switch (ctx) {
            case HTML_TEXT:
                if (lt && gt) return hit(ctx, attr, s, Verdict.STORED_XSS, "High", needs, "'<' and '>' are stored and rendered unencoded: new HTML tags can be injected.", probe);
                break;
            case ATTR_DQ:
                if (dq) return hit(ctx, attr, s, Verdict.STORED_XSS, "High", needs, "'\"' is rendered unencoded: the attribute can be closed and an event handler added.", probe);
                if (dangerousAttribute(attr)) return hit(ctx, attr, s, Verdict.POSSIBLE_XSS, "Medium", needs,
                        "Rendered inside the '" + attr + "' attribute: a javascript: URL or handler code may run without breaking out.", probe);
                break;
            case ATTR_SQ:
                if (sq) return hit(ctx, attr, s, Verdict.STORED_XSS, "High", needs, "''' is rendered unencoded: the attribute can be closed and an event handler added.", probe);
                if (dangerousAttribute(attr)) return hit(ctx, attr, s, Verdict.POSSIBLE_XSS, "Medium", needs,
                        "Rendered inside the '" + attr + "' attribute: a javascript: URL or handler code may run without breaking out.", probe);
                break;
            case ATTR_UNQUOTED:
                if (lt && gt) return hit(ctx, attr, s, Verdict.STORED_XSS, "High", needs, "Unquoted attribute with '<' '>' unencoded: the tag can be closed.", probe);
                return hit(ctx, attr, s, Verdict.POSSIBLE_XSS, "Medium", needs, "Unquoted attribute value: a space adds new attributes such as an event handler.", probe);
            case SCRIPT:
                if (par || s.contains(";")) return hit(ctx, attr, s, Verdict.STORED_XSS, "High", needs, "Rendered directly in JavaScript code: statements can be injected.", probe);
                if (lt && sl && gt) return hit(ctx, attr, s, Verdict.STORED_XSS, "High", needs, "'</script>' can be injected to close the script block.", probe);
                break;
            case SCRIPT_DQ:
            case SCRIPT_SQ:
            case SCRIPT_TPL: {
                String q = ctx == Ctx.SCRIPT_DQ ? "\"" : ctx == Ctx.SCRIPT_SQ ? "'" : "`";
                if (s.contains(q) && !bs) return hit(ctx, attr, s, Verdict.STORED_XSS, "High", needs, "The string delimiter " + q + " is not escaped: the JavaScript string can be closed.", probe);
                if (s.contains(q)) return hit(ctx, attr, s, Verdict.STORED_XSS, "High", needs, "Backslash is not escaped: \\" + q + " closes the string.", probe);
                if (ctx == Ctx.SCRIPT_TPL && s.contains("$") && s.contains("{") && s.contains("}"))
                    return hit(ctx, attr, s, Verdict.STORED_XSS, "High", needs, "'${' is not escaped inside a template literal: ${expression} executes.", probe);
                if (lt && sl && gt) return hit(ctx, attr, s, Verdict.STORED_XSS, "High", needs, "'</script>' can be injected to close the script block.", probe);
                break;
            }
            case COMMENT:
                if (lt && gt && s.contains("-")) return hit(ctx, attr, s, Verdict.STORED_XSS, "Medium", needs, "'-->' can close the HTML comment.", probe);
                break;
            case STYLE:
                if (lt && sl && gt) return hit(ctx, attr, s, Verdict.STORED_XSS, "High", needs, "'</style>' can be injected to close the style block.", probe);
                break;
            default:
                break;
        }
        return new Assessment(ctx, attr, s, Verdict.NEUTRALISED, "Information", needs,
                "The stored value is rendered here, but the characters needed to break out of this context are encoded.", probe);
    }

    private static Assessment hit(Ctx ctx, String attr, Set<String> s, Verdict v, String sev, String needs, String reason, boolean probe) {
        return new Assessment(ctx, attr, s, v, sev, needs, reason, probe);
    }

    static boolean dangerousAttribute(String attr) {
        return attr.startsWith("on") || attr.equals("href") || attr.equals("src") || attr.equals("action")
                || attr.equals("formaction") || attr.equals("data") || attr.equals("srcdoc") || attr.equals("style");
    }

    // ------------------------------------------------------------------ HTML / JS context (from ReflectScope)

    public static Ctx htmlContext(String body, int idx) {
        String before = body.substring(0, idx).toLowerCase(Locale.ROOT);
        int scriptOpen = lastTagOpen(before, "<script");
        if (scriptOpen > before.lastIndexOf("</script")) {
            int codeStart = before.indexOf('>', scriptOpen);
            if (codeStart >= 0) return jsStringState(body.substring(codeStart + 1, idx));
        }
        int styleOpen = lastTagOpen(before, "<style");
        if (styleOpen > before.lastIndexOf("</style") && before.indexOf('>', styleOpen) >= 0) return Ctx.STYLE;
        int cOpen = before.lastIndexOf("<!--");
        if (cOpen >= 0 && cOpen > before.lastIndexOf("-->")) return Ctx.COMMENT;
        int lt = before.lastIndexOf('<');
        int gt = before.lastIndexOf('>');
        if (lt > gt && lt + 1 < before.length() && Character.isLetter(before.charAt(lt + 1))) {
            char q = 0;
            for (int k = lt; k < idx; k++) {
                char c = body.charAt(k);
                if (q == 0 && (c == '"' || c == '\'')) {
                    int p = k - 1;
                    while (p > lt && Character.isWhitespace(body.charAt(p))) p--;
                    if (body.charAt(p) == '=') q = c;
                } else if (q != 0 && c == q) {
                    q = 0;
                }
            }
            if (q == '"') return Ctx.ATTR_DQ;
            if (q == '\'') return Ctx.ATTR_SQ;
            return Ctx.ATTR_UNQUOTED;
        }
        return Ctx.HTML_TEXT;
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

    static Ctx jsStringState(String code) {
        char q = 0;
        boolean line = false, block = false;
        for (int k = 0; k < code.length(); k++) {
            char c = code.charAt(k);
            char n = k + 1 < code.length() ? code.charAt(k + 1) : 0;
            if (line) { if (c == '\n') line = false; continue; }
            if (block) { if (c == '*' && n == '/') { block = false; k++; } continue; }
            if (q != 0) {
                if (c == '\\') { k++; continue; }
                if (c == q) q = 0;
                continue;
            }
            if (c == '/' && n == '/') { line = true; k++; continue; }
            if (c == '/' && n == '*') { block = true; k++; continue; }
            if (c == '"' || c == '\'' || c == '`') q = c;
        }
        if (q == '"') return Ctx.SCRIPT_DQ;
        if (q == '\'') return Ctx.SCRIPT_SQ;
        if (q == '`') return Ctx.SCRIPT_TPL;
        return Ctx.SCRIPT;
    }

    private static final Pattern ATTR = Pattern.compile("([a-zA-Z_:][-a-zA-Z0-9_:.]*)\\s*=\\s*(?:\"[^\"]*|'[^']*|[^\\s\"'=<>`]*)$");

    static String attributeName(String body, int idx) {
        int lt = body.lastIndexOf('<', idx);
        if (lt < 0) return "";
        Matcher m = ATTR.matcher(body.substring(lt, idx));
        return m.find() ? m.group(1).toLowerCase(Locale.ROOT) : "";
    }

    // ------------------------------------------------------------------ CSV

    /** The CSV cell that contains offset idx: column index, header name, unquoted content and the offset in it. */
    public record CsvCell(int row, int column, String header, String content, int offsetInContent) {}

    public static char delimiter(String body) {
        int nl = body.indexOf('\n');
        String first = nl < 0 ? body : body.substring(0, nl);
        int c = 0, s = 0, t = 0;
        boolean q = false;
        for (char ch : first.toCharArray()) {
            if (ch == '"') q = !q;
            else if (!q && ch == ',') c++;
            else if (!q && ch == ';') s++;
            else if (!q && ch == '\t') t++;
        }
        if (t > c && t >= s) return '\t';
        if (s > c) return ';';
        return ',';
    }

    /** Parses the CSV up to and including the cell that contains offset idx (quote-aware, RFC 4180 style). */
    public static CsvCell csvCell(String body, int idx) {
        char d = delimiter(body);
        int row = 0, col = 0, cellStart = 0;
        boolean q = false;
        List<String> headerCells = new ArrayList<>();
        int headerCellStart = 0;
        for (int k = 0; k < idx && k < body.length(); k++) {
            char ch = body.charAt(k);
            if (ch == '"') { q = !q; continue; }
            if (q) continue;
            if (ch == d || ch == '\n') {
                if (row == 0) headerCells.add(unquote(body.substring(headerCellStart, k)));
                if (ch == '\n') { row++; col = 0; } else col++;
                cellStart = k + 1;
                headerCellStart = k + 1;
            }
        }
        int end = cellStart;
        q = false;
        for (; end < body.length(); end++) {
            char ch = body.charAt(end);
            if (ch == '"') { q = !q; continue; }
            if (!q && (ch == d || ch == '\n' || ch == '\r')) break;
        }
        String raw = body.substring(cellStart, end);
        String content = unquote(raw);
        int rawOff = idx - cellStart;
        int off = contentOffset(raw, rawOff);
        String header = row > 0 && col < headerCells.size() ? headerCells.get(col) : "";
        return new CsvCell(row, col, header, content, off);
    }

    /** The text of a raw CSV cell: surrounding quotes removed, doubled quotes collapsed. */
    static String unquote(String raw) {
        String t = raw;
        if (t.endsWith("\r")) t = t.substring(0, t.length() - 1);
        if (t.length() >= 1 && t.charAt(0) == '"') {
            String inner = t.endsWith("\"") && t.length() >= 2 ? t.substring(1, t.length() - 1) : t.substring(1);
            return inner.replace("\"\"", "\"");
        }
        return t;
    }

    /** Offset within the unquoted content corresponding to rawOff in the raw cell. */
    static int contentOffset(String raw, int rawOff) {
        if (raw.isEmpty() || raw.charAt(0) != '"') return rawOff;
        int off = 0;
        for (int k = 1; k < rawOff && k < raw.length(); k++) {
            if (raw.charAt(k) == '"' && k + 1 < raw.length() && raw.charAt(k + 1) == '"') { k++; }
            off++;
        }
        return off;
    }

    static Assessment assessCsv(CsvCell c, String marker, boolean probe) {
        String col = c.header() == null || c.header().isEmpty() ? "column " + (c.column() + 1) : "column '" + c.header() + "'";
        String needs = "a leading = + - @";
        String content = c.content();
        if (!probe) {
            if (c.offsetInContent() == 0)
                return new Assessment(Ctx.CSV_CELL, col, null, Verdict.UNTESTED, "Information", needs,
                        "The stored value starts a cell of this export; enable the character probe to test whether a leading '=' is neutralised.", false);
            return new Assessment(Ctx.CSV_CELL, col, null, Verdict.BENIGN, "Information", needs,
                    "The stored value is exported inside a cell but does not start it.", false);
        }
        java.util.LinkedHashSet<String> s = new java.util.LinkedHashSet<>();
        if (c.offsetInContent() == 1 && !content.isEmpty() && Markers.FORMULA_TRIGGERS.indexOf(content.charAt(0)) >= 0) {
            s.add(String.valueOf(content.charAt(0)));
            return new Assessment(Ctx.CSV_CELL, col, s, Verdict.CSV_INJECTION, "Medium", needs,
                    "A stored value beginning with '" + content.charAt(0) + "' is exported unneutralised at the start of a cell: "
                            + "a spreadsheet opening this export evaluates it as a formula.", true);
        }
        if (c.offsetInContent() >= 1 && !content.isEmpty() && (content.charAt(0) == '\'' || content.charAt(0) == ' ' || content.charAt(0) == '\t'))
            return new Assessment(Ctx.CSV_CELL, col, s, Verdict.NEUTRALISED, "Information", needs,
                    "The leading '=' is neutralised (the cell is prefixed with " + (content.charAt(0) == '\'' ? "'" : "whitespace") + ").", true);
        if (c.offsetInContent() == 0)
            return new Assessment(Ctx.CSV_CELL, col, s, Verdict.NEUTRALISED, "Information", needs,
                    "The leading '=' was removed before export.", true);
        return new Assessment(Ctx.CSV_CELL, col, s, Verdict.BENIGN, "Information", needs,
                "The stored value is exported inside a cell but does not start it.", true);
    }

    // ------------------------------------------------------------------ viewer

    static final Pattern ADMIN = Pattern.compile("(?i)/(admin|administrator|manage|management|backoffice|back-office|staff|moderat\\w*|internal|dashboard|cms)(/|$|\\?|\\.)");

    /** Who sees the sink: the same credentials that wrote the value, another identity, or none. */
    public static String viewer(String sourceFp, String sinkFp, String path) {
        String v;
        if (sinkFp == null || sinkFp.isEmpty()) v = "no credentials";
        else if (sinkFp.equals(sourceFp)) v = "same session";
        else v = "other session";
        if (path != null && ADMIN.matcher(path).find()) v += " · admin page";
        return v;
    }
}
