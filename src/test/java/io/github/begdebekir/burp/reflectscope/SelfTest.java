package io.github.begdebekir.burp.reflectscope;

import io.github.begdebekir.burp.test.T;

import java.util.List;

public class SelfTest {
    static String htmlEnc(String s) {
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;").replace("'", "&#39;");
    }

    public static void main(String[] args) {
        String c = "rsabc123";
        String p = Reflection.payload(c);

        String raw = "<html><body><p>Hello " + p + "</p></body></html>";
        List<Reflection.Finding> f = Reflection.analyze(raw, c, true);
        T.eq("HTML context", Reflection.Context.HTML, f.get(0).context());
        T.check("HTML raw reflection exploitable", f.get(0).exploitable() && f.get(0).severity().equals("High"));
        T.eq("only one finding for one reflection block", 1, f.size());

        String enc = "<html><p>Hello " + htmlEnc(p) + "</p></html>";
        f = Reflection.analyze(enc, c, true);
        T.check("encoded HTML not exploitable", !f.get(0).exploitable());
        T.check("encoded: < did not survive", !f.get(0).survived().contains("<"));
        T.check("encoded: ( survived", f.get(0).survived().contains("("));

        String attr = "<input type=\"text\" value=\"" + p.replace("<", "&lt;").replace(">", "&gt;") + "\">";
        f = Reflection.analyze(attr, c, true);
        T.eq("double-quoted attribute context", Reflection.Context.ATTR_DQ, f.get(0).context());
        T.eq("attribute name", "value", f.get(0).attribute());
        T.check("quote breakout exploitable", f.get(0).exploitable());

        String href = "<a href='" + htmlEnc(p) + "'>x</a>";
        f = Reflection.analyze(href, c, true);
        T.eq("single-quoted href", Reflection.Context.ATTR_SQ, f.get(0).context());
        T.eq("href is dangerous -> Medium", "Medium", f.get(0).severity());

        String js = "<script>var q = \"" + p.replace("\"", "\\\"").replace("<", "\\u003c") + "\";</script>";
        f = Reflection.analyze(js, c, true);
        T.eq("JS double-quoted string", Reflection.Context.SCRIPT_DQ, f.get(0).context());

        String jsRaw = "<script>var q = '" + p + "';</script>";
        f = Reflection.analyze(jsRaw, c, true);
        T.eq("JS single-quoted string", Reflection.Context.SCRIPT_SQ, f.get(0).context());
        T.check("JS string breakout exploitable", f.get(0).exploitable());

        T.eq("comment context", Reflection.Context.COMMENT, Reflection.context("<!-- debug " + c + " -->", 11));
        T.eq("script with comments", Reflection.Context.SCRIPT, Reflection.jsStringState("var a = 'x'; // it's\nvar b = "));
        T.eq("unquoted attribute", Reflection.Context.ATTR_UNQUOTED, Reflection.context("<div class=" + c + ">", 11));
        T.eq("tag text after closed tag is HTML", Reflection.Context.HTML, Reflection.context("<b class='x'>" + c, 13));

        f = Reflection.analyze("{\"q\":\"" + p + "\"}", c, false);
        T.eq("JSON response is NON_HTML", Reflection.Context.NON_HTML, f.get(0).context());
        T.check("JSON not marked exploitable", !f.get(0).exploitable());
        T.check("not reflected -> no findings", Reflection.analyze("<p>nothing</p>", c, true).isEmpty());
        List<String> crlf = Reflection.crlfPayloads("rsq1");
        T.check("CRLF payloads: raw CRLF, LF, double-encoded, unicode", crlf.size() == 4 && crlf.get(0).contains("\r\n") && crlf.get(3).contains("\u560d\u560a"));
        List<String[]> hdrs = List.of(new String[]{"Location", "/next?u=rsq1"}, new String[]{"X-Rs-Crlf", "rsq1"});
        T.eq("header reflection found", List.of("Location"), Reflection.headersContaining(java.util.Collections.singletonList(hdrs.get(0)), "rsq1"));
        T.check("CRLF injected header detected", Reflection.crlfInjected(hdrs, "rsq1"));
        T.check("canary inside Location only is not CRLF", !Reflection.crlfInjected(java.util.Collections.<String[]>singletonList(new String[]{"Location", "/a?x=rsq1\r\nX-Rs-Crlf: rsq1"}), "rsq1"));
        T.done();
    }
}
