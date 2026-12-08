package io.github.begdebekir.burp.reflectscope;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.Http;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.MimeType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.scanner.scancheck.ActiveScanCheck;
import burp.api.montoya.scanner.scancheck.PassiveScanCheck;
import burp.api.montoya.scanner.scancheck.ScanCheckType;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import io.github.begdebekir.burp.common.Issues;
import io.github.begdebekir.burp.common.Net;
import io.github.begdebekir.burp.common.ResultsTable;
import io.github.begdebekir.burp.common.Text;
import io.github.begdebekir.burp.common.Ui;
import io.github.begdebekir.burp.common.Workers;

import javax.swing.*;
import java.awt.*;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicInteger;

/** ReflectScope — finds reflected input and tells you which characters survive in which context. */
public class ReflectScopeExtension implements BurpExtension {
    static final String NAME = "ReflectScope";
    static final String BG = "Cross-site scripting happens when user input is placed in a page without encoding suited to its context. "
            + "Whether a reflection is exploitable depends on where it lands (HTML, attribute, script, comment) and which characters the application leaves unencoded.";
    static final Set<MimeType> TEXTUAL = Set.of(MimeType.HTML, MimeType.JSON, MimeType.SCRIPT, MimeType.PLAIN_TEXT, MimeType.XML,
            MimeType.UNRECOGNIZED, MimeType.AMBIGUOUS);
    static final Set<String> BORING = Set.of("true", "false", "null", "none", "undefined", "json", "html", "page", "home", "index", "list");

    private MontoyaApi api;
    private ExecutorService pool;
    private ResultsTable reflections;
    private ResultsTable probes;
    private JCheckBox record;
    private final Set<String> seen = ConcurrentHashMap.newKeySet();
    private final AtomicInteger n1 = new AtomicInteger();
    private final AtomicInteger n2 = new AtomicInteger();

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName(NAME);
        pool = Workers.pool(api, "reflectscope", 3);
        api.scanner().registerPassiveScanCheck(new Passive(), ScanCheckType.PER_REQUEST);
        api.scanner().registerActiveScanCheck(new Active(), ScanCheckType.PER_INSERTION_POINT);
        api.http().registerHttpHandler(new Recorder());
        api.userInterface().registerContextMenuItemsProvider(new Menu());
        SwingUtilities.invokeLater(() -> {
            record = new JCheckBox("Record reflections from in-scope Proxy traffic", Ui.prefBool(api, "rs.record", true));
            record.addActionListener(e -> Ui.savePrefBool(api, "rs.record", record.isSelected()));
            reflections = new ResultsTable(api, new String[]{"#", "Method", "URL", "Reflected parameters", "MIME"},
                    new Class<?>[]{Integer.class, String.class, String.class, String.class, String.class});
            reflections.persistIn("reflections");
            reflections.setColumnWidths(40, 60, 520, 320, 80);
            probes = new ResultsTable(api, new String[]{"#", "URL", "Parameter", "Context", "Unencoded chars", "Verdict", "Why"},
                    new Class<?>[]{Integer.class, String.class, String.class, String.class, String.class, String.class, String.class});
            probes.persistIn("probes");
            probes.setColumnWidths(40, 330, 120, 170, 170, 90, 420);
            JTabbedPane tabs = new JTabbedPane();
            tabs.addTab("Context probes", probes);
            tabs.addTab("Passive reflections", reflections);
            JPanel root = new JPanel(new BorderLayout());
            JPanel top = new JPanel(new BorderLayout());
            top.add(Ui.header("ReflectScope — reflection & XSS context analysis",
                    "Right-click a request → <b>Probe reflections</b>: every parameter gets a canary with "
                            + String.join(" ", Reflection.PROBE) + " and ReflectScope reports the context and which characters survive unencoded."), BorderLayout.NORTH);
            top.add(Ui.row(record), BorderLayout.SOUTH);
            root.add(top, BorderLayout.NORTH);
            root.add(tabs, BorderLayout.CENTER);
            Ui.themed(api, root);
            api.userInterface().registerSuiteTab(NAME, root);
        });
        api.logging().logToOutput(NAME + " loaded.");
    }

    static boolean isHtml(HttpResponse r) {
        MimeType m = r.statedMimeType();
        MimeType i = r.inferredMimeType();
        return m == MimeType.HTML || (m != MimeType.JSON && m != MimeType.SCRIPT && m != MimeType.PLAIN_TEXT && i == MimeType.HTML);
    }

    /** Parameter names whose (decoded) value appears in the response body. */
    static List<String> reflected(HttpRequest req, String body) {
        List<String> out = new ArrayList<>();
        for (ParsedHttpParameter p : req.parameters()) {
            String v = decode(p.value());
            if (v.length() < 4 || BORING.contains(v.toLowerCase()) || v.matches("\\d{1,4}")) continue;
            if (body.contains(v) && !out.contains(p.name())) out.add(p.name());
        }
        return out;
    }

    static String decode(String v) {
        try {
            return URLDecoder.decode(v, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return v;
        }
    }

    // ------------------------------------------------------------- scanning

    private final class Passive implements PassiveScanCheck {
        @Override public String checkName() { return "ReflectScope passive"; }

        @Override
        public AuditResult doCheck(HttpRequestResponse rr) {
            if (!Net.ok(rr) || !TEXTUAL.contains(rr.response().mimeType())) return AuditResult.auditResult();
            List<String> names = reflected(rr.request(), rr.response().bodyToString());
            if (names.isEmpty()) return AuditResult.auditResult();
            List<String> values = new ArrayList<>();
            for (String nm : names) values.add(decode(rr.request().parameterValue(nm)));
            return AuditResult.auditResult(Issues.issue("Input reflected in response (ReflectScope)",
                    "The values of these parameters are reflected in the response: " + Issues.code(String.join(", ", names))
                            + "<br>Run an active scan or right-click → <b>ReflectScope: probe reflections</b> to check which characters survive.",
                    "Encode output for the context it is written to (HTML, attribute, JavaScript, URL).", BG, rr,
                    AuditIssueSeverity.INFORMATION, AuditIssueConfidence.CERTAIN,
                    Issues.markResponse(rr, values.toArray(new String[0]))));
        }

        @Override
        public ConsolidationAction consolidateIssues(AuditIssue a, AuditIssue b) {
            return Issues.consolidate(a, b);
        }
    }

    private final class Active implements ActiveScanCheck {
        @Override public String checkName() { return "ReflectScope context probe"; }

        @Override
        public AuditResult doCheck(HttpRequestResponse base, AuditInsertionPoint ip, Http http) {
            String canary = "rs" + Text.rand(6);
            HttpRequest attack = ip.buildHttpRequestWithPayload(ByteArray.byteArray(Reflection.payload(canary)));
            HttpRequestResponse rr = Net.send(http, attack);
            if (rr == null) return AuditResult.auditResult();
            List<AuditIssue> issues = new ArrayList<>();
            List<String> inHeaders = Reflection.headersContaining(headerPairs(rr), canary);
            if (!inHeaders.isEmpty()) {
                HttpRequestResponse hit = crlf(v -> ip.buildHttpRequestWithPayload(ByteArray.byteArray(v)), http);
                if (hit != null) issues.add(crlfIssue(base, hit, ip.name(), inHeaders));
            }
            if (!rr.response().bodyToString().contains(canary)) return AuditResult.auditResult(issues);
            for (Reflection.Finding f : Reflection.analyze(rr.response().bodyToString(), canary, isHtml(rr.response()))) {
                if (!f.exploitable() && !f.severity().equals("Low")) continue;
                issues.add(toIssue(base, rr, ip.name(), canary, f));
            }
            return AuditResult.auditResult(issues);
        }

        @Override
        public ConsolidationAction consolidateIssues(AuditIssue a, AuditIssue b) {
            return Issues.consolidate(a, b);
        }
    }

    AuditIssue toIssue(HttpRequestResponse base, HttpRequestResponse rr, String param, String canary, Reflection.Finding f) {
        AuditIssueSeverity sev = switch (f.severity()) {
            case "High" -> AuditIssueSeverity.HIGH;
            case "Medium" -> AuditIssueSeverity.MEDIUM;
            case "Low" -> AuditIssueSeverity.LOW;
            default -> AuditIssueSeverity.INFORMATION;
        };
        String detail = "The value of parameter " + Issues.code(param) + " is reflected in the response in <b>" + Text.html(f.context().label) + "</b> context"
                + (f.attribute().isEmpty() ? "" : " (attribute " + Issues.code(f.attribute()) + ")") + ".<br><br>"
                + "<b>Characters returned unencoded:</b> " + Issues.code(f.survived().isEmpty() ? "none" : String.join(" ", f.survived())) + "<br>"
                + "<b>Assessment:</b> " + Text.html(f.reason()) + "<br><br>Probe canary: " + Issues.code(canary)
                + "<br>Context snippet: " + Issues.code(Text.snippet(rr.response().bodyToString(), f.index(), 80));
        return Issues.issue(f.exploitable() && f.severity().equals("High") ? "Cross-site scripting (reflected) — ReflectScope" : "Unsafe reflection — ReflectScope",
                detail,
                "Apply context-aware output encoding (HTML entity, attribute, JavaScript string escaping) and a strict Content-Security-Policy.",
                BG, base, sev, f.severity().equals("High") ? AuditIssueConfidence.FIRM : AuditIssueConfidence.TENTATIVE,
                Issues.mark(rr, canary, canary));
    }

    static List<String[]> headerPairs(HttpRequestResponse rr) {
        List<String[]> l = new ArrayList<>();
        if (rr != null && rr.response() != null) rr.response().headers().forEach(h -> l.add(new String[]{h.name(), h.value()}));
        return l;
    }

    /**
     * The value lands in a response header: try CR/LF payloads and report header injection (response splitting) when a
     * new header appears. Returns the successful attack, or null.
     */
    HttpRequestResponse crlf(java.util.function.Function<String, HttpRequest> build, Http http) {
        String canary = "rs" + Text.rand(6);
        for (String payload : Reflection.crlfPayloads(canary)) {
            HttpRequestResponse rr = Net.send(http, build.apply(payload));
            if (rr != null && Reflection.crlfInjected(headerPairs(rr), canary)) return rr;
        }
        return null;
    }

    AuditIssue crlfIssue(HttpRequestResponse base, HttpRequestResponse rr, String param, List<String> inHeaders) {
        return Issues.issue("HTTP response header injection (CRLF) — ReflectScope",
                "The value of parameter " + Issues.code(param) + " is written into the response header(s) " + Issues.code(String.join(", ", inHeaders))
                        + " and carriage-return / line-feed characters are not removed: the probe created a new response header "
                        + Issues.code(Reflection.CRLF_HEADER) + ".<br>Attackers can set cookies (session fixation), inject headers that disable security "
                        + "controls, poison caches or split the response to deliver arbitrary content (XSS).",
                "Reject or strip CR (\\r) and LF (\\n) — and their encoded / Unicode look-alikes — from any value placed in a response header; use framework APIs that validate header values.",
                BG, base, AuditIssueSeverity.HIGH, AuditIssueConfidence.CERTAIN, Issues.mark(rr, Reflection.CRLF_HEADER, Reflection.CRLF_HEADER));
    }

    // ---------------------------------------------------------- manual probe

    void probeAll(HttpRequestResponse rr) {
        HttpRequest req = rr.request();
        List<ParsedHttpParameter> params = Net.injectable(req, false);
        if (params.isEmpty()) {
            api.logging().logToOutput("ReflectScope: no parameters in " + req.url());
            return;
        }
        for (ParsedHttpParameter p : params) {
            String canary = "rs" + Text.rand(6);
            HttpRequestResponse res = Net.send(api, Net.withParamValue(req, p, Reflection.payload(canary)));
            if (res == null) continue;
            String body = res.response().bodyToString();
            List<Reflection.Finding> fs = Reflection.analyze(body, canary, isHtml(res.response()));
            HttpRequestResponse marked = Issues.mark(res, canary, canary);
            List<String> inHeaders = Reflection.headersContaining(headerPairs(res), canary);
            if (!inHeaders.isEmpty()) {
                HttpRequestResponse hit = crlf(v -> Net.withParamValue(req, p, v), api.http());
                probes.add(new Object[]{n2.incrementAndGet(), Text.truncate(req.url(), 160), p.name() + " (" + p.type() + ")", "response header " + String.join(", ", inHeaders),
                        hit != null ? "CR LF" : "-", hit != null ? "High" : "Information",
                        hit != null ? "CRLF injection: a new response header was created" : "reflected into a header; CR/LF are filtered"},
                        hit != null ? ResultsTable.RED : null, "Probe", hit != null ? hit : res);
                if (hit != null) {
                    try {
                        api.siteMap().add(crlfIssue(rr, hit, p.name(), inHeaders));
                    } catch (Exception ignored) {
                        // Community edition
                    }
                }
                if (fs.isEmpty()) continue;
            }
            if (fs.isEmpty()) {
                probes.add(new Object[]{n2.incrementAndGet(), Text.truncate(req.url(), 160), p.name() + " (" + p.type() + ")", "not reflected", "-", "-", ""},
                        null, "Probe", marked);
                continue;
            }
            for (Reflection.Finding f : fs) {
                Color c = f.severity().equals("High") ? ResultsTable.RED : f.severity().equals("Medium") ? ResultsTable.ORANGE : null;
                probes.add(new Object[]{n2.incrementAndGet(), Text.truncate(req.url(), 160), p.name() + " (" + p.type() + ")", f.context().label + (f.attribute().isEmpty() ? "" : " [" + f.attribute() + "]"),
                        f.survived().isEmpty() ? "none" : String.join(" ", f.survived()), f.severity(), f.reason()}, c, "Probe", marked);
                if (f.exploitable() && !f.severity().equals("Information")) {
                    try {
                        api.siteMap().add(toIssue(rr, res, p.name(), canary, f));
                    } catch (Exception ignored) {
                        // Community edition
                    }
                }
            }
        }
    }

    private final class Recorder implements HttpHandler {
        @Override
        public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent r) {
            return RequestToBeSentAction.continueWith(r);
        }

        @Override
        public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived resp) {
            if (record != null && record.isSelected() && resp.toolSource().isFromTool(ToolType.PROXY)
                    && resp.initiatingRequest().isInScope() && TEXTUAL.contains(resp.mimeType())
                    && resp.initiatingRequest().hasParameters()) {
                HttpRequestResponse rr = HttpRequestResponse.httpRequestResponse(resp.initiatingRequest(), resp);
                Workers.run(api, pool, () -> {
                    HttpRequest req = rr.request();
                    List<String> names = reflected(req, rr.response().bodyToString());
                    if (!names.isEmpty() && seen.add(req.method() + Net.origin(req) + req.pathWithoutQuery() + names)) {
                        reflections.add(new Object[]{n1.incrementAndGet(), req.method(), Text.truncate(req.url(), 200), String.join(", ", names), rr.response().mimeType().description()},
                                null, "Request", rr);
                    }
                });
            }
            return ResponseReceivedAction.continueWith(resp);
        }
    }

    private final class Menu implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent event) {
            List<HttpRequestResponse> sel = new ArrayList<>(event.selectedRequestResponses());
            event.messageEditorRequestResponse().ifPresent(m -> sel.add(m.requestResponse()));
            if (sel.isEmpty()) return List.of();
            JMenuItem item = new JMenuItem("ReflectScope: probe reflections (" + sel.size() + ")");
            item.addActionListener(e -> sel.forEach(rr -> Workers.run(api, pool, () -> probeAll(rr))));
            return List.of(item);
        }
    }
}
