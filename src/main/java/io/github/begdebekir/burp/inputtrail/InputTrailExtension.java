package io.github.begdebekir.burp.inputtrail;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.sitemap.SiteMapFilter;
import burp.api.montoya.sitemap.SiteMapNode;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import io.github.begdebekir.burp.common.Issues;
import io.github.begdebekir.burp.common.Net;
import io.github.begdebekir.burp.common.ResultsTable;
import io.github.begdebekir.burp.common.Text;
import io.github.begdebekir.burp.common.Ui;
import io.github.begdebekir.burp.common.Workers;

import javax.swing.*;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.tree.DefaultMutableTreeNode;
import javax.swing.tree.DefaultTreeCellRenderer;
import javax.swing.tree.DefaultTreeModel;
import java.awt.*;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * InputTrail — maps where a submitted value travels across the application.
 *
 * <p>A unique marker is written into a chosen input. Every later in-scope response (Proxy, Repeater and the
 * extension's own re-checks) is searched for live markers. A marker that surfaces in a response whose own request did
 * not carry it is a <b>sink</b>: the value was stored and is rendered elsewhere. Each sink is classified by output
 * context (HTML body, attribute, JavaScript string, JSON, CSV cell, header) and by who sees it, and an optional inert
 * character probe decides whether a stored XSS or CSV formula-injection path exists.</p>
 */
public class InputTrailExtension implements BurpExtension {
    static final String NAME = "InputTrail";
    static final String TRAIL_KEY = "inputtrail.trail";
    static final String DEFAULT_SKIP = "csrf|xsrf|token|nonce|captcha|password|passwd|pwd|otp|_method|submit|viewstate|eventvalidation";
    static final Pattern UNSAFE_GET = Pattern.compile("(?i)(log-?out|sign-?out|log-?off|delete|remove|destroy|unsubscribe|revoke|reset)");
    static final int MAX_EVIDENCE = 500;

    private MontoyaApi api;
    private ExecutorService pool;
    private final Trail trail = new Trail();
    private ResultsTable sinks;
    private ResultsTable inputs;
    private final AtomicInteger sinkCounter = new AtomicInteger();
    private final AtomicInteger inputCounter = new AtomicInteger();
    private final AtomicInteger findings = new AtomicInteger();
    private final AtomicInteger autoTracked = new AtomicInteger();
    private final Set<String> autoSignatures = ConcurrentHashMap.newKeySet();
    /** Evidence of the marked / probe request per seed id, as Burp temp-file copies; bounded. */
    private final Map<Integer, HttpRequestResponse[]> evidence = Collections.synchronizedMap(new LinkedHashMap<>(64, 0.75f, false) {
        @Override protected boolean removeEldestEntry(Map.Entry<Integer, HttpRequestResponse[]> e) { return size() > MAX_EVIDENCE; }
    });

    private JCheckBox probe;
    private JCheckBox autoTrack;
    private JCheckBox refetchReferer;
    private JCheckBox scopeOnly;
    private JCheckBox reportIssues;
    private JTextField skipParams;
    private JSpinner delayMs;
    private JSpinner sweepMax;
    private JSpinner autoMax;
    private JLabel stats;
    private JTree tree;

    // Settings mirrored into volatile fields so worker and handler threads never read Swing components.
    private volatile boolean probeOn, autoOn, refererOn = true, scopeOn = true, issuesOn = true;
    private volatile int delay, sweepLimit = 200, autoLimit = 25;
    private volatile Pattern skip = compileSkip(DEFAULT_SKIP);

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName(NAME);
        pool = Workers.pool(api, "inputtrail", 3);
        probeOn = Ui.prefBool(api, "it.probe", false);
        autoOn = Ui.prefBool(api, "it.auto", false);
        refererOn = Ui.prefBool(api, "it.referer", true);
        scopeOn = Ui.prefBool(api, "it.scope", true);
        issuesOn = Ui.prefBool(api, "it.issues", true);
        delay = parseInt(Ui.pref(api, "it.delay", "0"), 0);
        sweepLimit = parseInt(Ui.pref(api, "it.sweep", "200"), 200);
        autoLimit = parseInt(Ui.pref(api, "it.automax", "25"), 25);
        skip = compileSkip(Ui.pref(api, "it.skip", DEFAULT_SKIP));
        loadTrail();
        SwingUtilities.invokeLater(() -> {
            JComponent ui = buildUi();
            Ui.themed(api, ui);
            api.userInterface().registerSuiteTab(NAME, ui);
            refreshTree();
        });
        api.http().registerHttpHandler(new Watcher());
        api.userInterface().registerContextMenuItemsProvider(new Menu());
        api.extension().registerUnloadingHandler(() -> {
            if (pool != null) pool.shutdownNow();
            try {
                saveTrail();
                if (sinks != null) sinks.saveNow();
                if (inputs != null) inputs.saveNow();
            } catch (Throwable t) {
                api.logging().logToError("InputTrail: could not save state: " + t, t);
            }
        });
        api.logging().logToOutput(NAME + " loaded — right-click a request that submits a value and choose "
                + "\"InputTrail: track this input\", then browse the application: InputTrail lists every page where the value surfaces.");
    }

    // ------------------------------------------------------------------ persistence of the trail

    private void loadTrail() {
        try {
            var data = api.persistence().extensionData();
            String json = data == null ? null : data.getString(TRAIL_KEY);
            if (json != null) trail.restoreFrom(Trail.fromJson(json));
        } catch (Throwable t) {
            api.logging().logToError("InputTrail: could not restore tracked inputs: " + t, t);
        }
    }

    private void saveTrail() {
        try {
            var data = api.persistence().extensionData();
            if (data != null) data.setString(TRAIL_KEY, trail.toJson());
        } catch (Throwable t) {
            api.logging().logToError("InputTrail: could not save tracked inputs: " + t, t);
        }
    }

    // ------------------------------------------------------------------ UI

    private JComponent buildUi() {
        probe = new JCheckBox("Send an inert character probe to test which characters survive (one extra request per tracked input)", probeOn);
        probe.setToolTipText("Opt-in. After the marker, InputTrail writes a second marker separated by single characters "
                + "(= < > \" ' ` \\ / ( ) { } $ ; -). No script, tag name or event handler is ever sent.");
        probe.putClientProperty("html.disable", Boolean.TRUE);
        autoTrack = new JCheckBox("Automatically track in-scope Proxy form submissions (replays each endpoint once with markers)", autoOn);
        refetchReferer = new JCheckBox("Re-fetch the Referer page after tracking", refererOn);
        scopeOnly = new JCheckBox("Only scan in-scope responses", scopeOn);
        reportIssues = new JCheckBox("Report findings as Burp issues", issuesOn);
        skipParams = new JTextField(Ui.pref(api, "it.skip", DEFAULT_SKIP), 40);
        skipParams.setToolTipText("Regular expression of parameter names never marked by \"track all\" or auto-tracking (CSRF tokens, passwords...).");
        delayMs = new JSpinner(new SpinnerNumberModel(delay, 0, 60000, 50));
        sweepMax = new JSpinner(new SpinnerNumberModel(Math.max(1, sweepLimit), 1, 5000, 10));
        autoMax = new JSpinner(new SpinnerNumberModel(Math.max(1, autoLimit), 1, 1000, 5));
        stats = new JLabel();
        for (JCheckBox b : List.of(probe, autoTrack, refetchReferer, scopeOnly, reportIssues)) b.addActionListener(e -> applySettings());
        for (JSpinner s : List.of(delayMs, sweepMax, autoMax)) s.addChangeListener(e -> applySettings());
        skipParams.getDocument().addDocumentListener(new DocumentListener() {
            @Override public void insertUpdate(DocumentEvent e) { applySettings(); }
            @Override public void removeUpdate(DocumentEvent e) { applySettings(); }
            @Override public void changedUpdate(DocumentEvent e) { applySettings(); }
        });
        JButton sweep = Ui.button("Re-check the site map now", e -> sweepSiteMap());
        sweep.setToolTipText("Re-requests in-scope GET pages of the site map (up to the limit, skipping logout/delete-like URLs) and searches them for live markers.");
        JButton forget = Ui.button("Forget tracked inputs", e -> {
            int ok = JOptionPane.showConfirmDialog(Ui.parent(api, stats), "Stop tracking every marker? Results stay in the tables.",
                    NAME, JOptionPane.OK_CANCEL_OPTION);
            if (ok == JOptionPane.OK_OPTION) {
                trail.clear();
                Workers.run(api, pool, this::saveTrail);
                refreshTree();
                updateStats();
            }
        });

        JPanel left = Ui.stack(
                Ui.row(probe),
                Ui.row(autoTrack),
                Ui.row(refetchReferer, scopeOnly, reportIssues),
                Ui.field("Never mark parameters matching: ", skipParams));
        JPanel right = Ui.stack(
                Ui.field("Delay between requests (ms): ", delayMs),
                Ui.field("Site-map re-check limit (pages): ", sweepMax),
                Ui.field("Auto-track limit (endpoints): ", autoMax),
                Ui.row(sweep, forget),
                Ui.row(stats));
        JPanel config = new JPanel(new GridLayout(1, 2, 8, 0));
        config.add(left);
        config.add(right);

        sinks = new ResultsTable(api,
                new String[]{"#", "Sink (shown at)", "Source (written at)", "Parameter", "Context", "Viewer", "Survived", "Verdict"},
                new Class<?>[]{Integer.class, String.class, String.class, String.class, String.class, String.class, String.class, String.class});
        sinks.persistIn("sinks");
        sinks.setReportTitle("InputTrail — where submitted input surfaces");
        sinks.setColumnWidths(40, 300, 300, 90, 220, 150, 140, 190);

        inputs = new ResultsTable(api,
                new String[]{"#", "Method", "Source URL", "Parameter", "Marker", "Probe marker", "Status", "Origin"},
                new Class<?>[]{Integer.class, String.class, String.class, String.class, String.class, String.class, String.class, String.class});
        inputs.persistIn("inputs");
        inputs.setReportTitle("InputTrail — tracked inputs");
        inputs.setColumnWidths(40, 60, 380, 110, 110, 110, 70, 80);

        tree = new JTree(new DefaultTreeModel(new DefaultMutableTreeNode("Tracked inputs")));
        tree.setCellRenderer(new DefaultTreeCellRenderer() {
            @Override
            public Component getTreeCellRendererComponent(JTree t, Object v, boolean sel, boolean exp, boolean leaf, int row, boolean focus) {
                putClientProperty("html.disable", Boolean.TRUE); // labels contain URLs and names from HTTP traffic
                return super.getTreeCellRendererComponent(t, v, sel, exp, leaf, row, focus);
            }
        });

        // Rows restored from the project are added on the EDT after this method: continue numbering after them.
        Ui.later(() -> {
            sinkCounter.accumulateAndGet(sinks.rowCount(), Math::max);
            inputCounter.accumulateAndGet(inputs.rowCount(), Math::max);
            updateStats();
        });

        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab("Sinks", sinks);
        tabs.addTab("Trail (source → sinks)", new JScrollPane(tree));
        tabs.addTab("Tracked inputs", inputs);

        JPanel top = new JPanel(new BorderLayout());
        top.add(Ui.header("InputTrail — where does a submitted value surface?",
                "Right-click a request → <b>InputTrail: track this input</b>. A unique marker is written into the input; every later in-scope "
                        + "response that shows it (another page, another user, an export) is a <b>sink</b>, classified by output context. "
                        + "<b>STORED XSS</b> / <b>CSV INJECTION</b> = the breakout characters survive at the sink."), BorderLayout.NORTH);
        top.add(config, BorderLayout.CENTER);
        JPanel root = new JPanel(new BorderLayout());
        root.add(top, BorderLayout.NORTH);
        root.add(tabs, BorderLayout.CENTER);
        updateStats();
        return root;
    }

    private void applySettings() {
        probeOn = probe.isSelected();
        autoOn = autoTrack.isSelected();
        refererOn = refetchReferer.isSelected();
        scopeOn = scopeOnly.isSelected();
        issuesOn = reportIssues.isSelected();
        delay = (Integer) delayMs.getValue();
        sweepLimit = (Integer) sweepMax.getValue();
        autoLimit = (Integer) autoMax.getValue();
        skip = compileSkip(skipParams.getText());
        Ui.savePrefBool(api, "it.probe", probeOn);
        Ui.savePrefBool(api, "it.auto", autoOn);
        Ui.savePrefBool(api, "it.referer", refererOn);
        Ui.savePrefBool(api, "it.scope", scopeOn);
        Ui.savePrefBool(api, "it.issues", issuesOn);
        Ui.savePref(api, "it.delay", String.valueOf(delay));
        Ui.savePref(api, "it.sweep", String.valueOf(sweepLimit));
        Ui.savePref(api, "it.automax", String.valueOf(autoLimit));
        Ui.savePref(api, "it.skip", skipParams.getText());
    }

    static Pattern compileSkip(String s) {
        try {
            return s == null || s.isBlank() ? null : Pattern.compile("(?i)(" + s.trim() + ")");
        } catch (PatternSyntaxException e) {
            return Pattern.compile("(?i)(" + DEFAULT_SKIP + ")");
        }
    }

    private static int parseInt(String s, int def) {
        try { return Integer.parseInt(s.trim()); } catch (RuntimeException e) { return def; }
    }

    private void updateStats() {
        Ui.later(() -> {
            if (stats != null) stats.setText("Tracked inputs: " + trail.size() + " | Sinks: " + sinkCounter.get() + " | Findings: " + findings.get());
        });
    }

    private void refreshTree() {
        List<Trail.Seed> all = trail.seeds();
        List<List<String>> labels = new ArrayList<>();
        for (Trail.Seed s : all) labels.add(trail.sinkLabels(s));
        Ui.later(() -> {
            if (tree == null) return;
            DefaultMutableTreeNode root = new DefaultMutableTreeNode("Tracked inputs (" + all.size() + ")");
            for (int i = 0; i < all.size(); i++) {
                Trail.Seed s = all.get(i);
                List<String> ls = labels.get(i);
                DefaultMutableTreeNode n = new DefaultMutableTreeNode(s.label() + " · " + s.marker + " · "
                        + (ls.isEmpty() ? "no sink yet" : ls.size() + " sink" + (ls.size() == 1 ? "" : "s")));
                for (String l : ls) n.add(new DefaultMutableTreeNode("→ " + l));
                root.add(n);
            }
            tree.setModel(new DefaultTreeModel(root));
            for (int r = 0; r < tree.getRowCount() && r < 400; r++) tree.expandRow(r);
        });
    }

    // ------------------------------------------------------------------ seeding

    private void pause() {
        int d = delay;
        if (d > 0) Workers.sleep(d);
    }

    /**
     * Parameters InputTrail can mark: URL, body, JSON string values and XML. Cookies and file parts are left alone.
     * With {@code only} (keys "TYPE:name") exactly those are returned, skip list ignored (an explicit user choice).
     */
    List<ParsedHttpParameter> candidates(HttpRequest req, Set<String> only) {
        List<ParsedHttpParameter> out = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        byte[] raw = null;
        for (ParsedHttpParameter p : req.parameters()) {
            HttpParameterType t = p.type();
            if (t != HttpParameterType.URL && t != HttpParameterType.BODY && t != HttpParameterType.JSON && t != HttpParameterType.XML) continue;
            String key = paramKey(p);
            if (!seen.add(key)) continue;
            if (t == HttpParameterType.JSON) {
                if (raw == null) raw = req.toByteArray().getBytes();
                int s = p.valueOffsets().startIndexInclusive();
                if (s <= 0 || s > raw.length || raw[s - 1] != '"') continue; // numbers, booleans, null: changing the type breaks the request
            }
            if (only != null) {
                if (only.contains(key)) out.add(p);
                continue;
            }
            if (Markers.isMarker(p.value())) continue;
            Pattern sk = skip;
            if (sk != null && sk.matcher(p.name()).find()) continue;
            out.add(p);
        }
        return out;
    }

    static String paramKey(ParsedHttpParameter p) {
        return p.type().name() + ":" + p.name();
    }

    static HttpRequest withValue(HttpRequest r, HttpParameterType type, String name, String value) {
        ParsedHttpParameter p = r.parameter(name, type);
        return p == null ? r : Net.withParamValue(r, p, value);
    }

    /** Short fingerprint of the request's credentials (Cookie + Authorization), empty when it carries none. */
    static String fingerprint(HttpRequest r) {
        String c = r.headerValue("Cookie");
        String a = r.headerValue("Authorization");
        if (Text.isBlank(c) && Text.isBlank(a)) return "";
        return Text.hash("SHA-256", (c == null ? "" : c.trim()) + "\n" + (a == null ? "" : a.trim())).substring(0, 16);
    }

    /** Writes markers into the chosen parameters (all candidates when {@code only} is null). Runs on the worker pool. */
    void track(HttpRequestResponse base, Set<String> only, String origin) {
        HttpRequest req = base.request();
        try {
            List<ParsedHttpParameter> ps = candidates(req, only);
            if (ps.isEmpty()) {
                log("nothing to track in " + req.method() + " " + req.url() + " (no markable parameter).");
                return;
            }
            String fp = fingerprint(req);
            List<Trail.Seed> seeds = new ArrayList<>();
            HttpRequest marked = req;
            for (ParsedHttpParameter p : ps) {
                String m = Markers.marker();
                // Registered before sending, so a page rendered while the request is in flight is matched too.
                seeds.add(trail.add(m, req.method(), req.url(), p.name(), p.type().name(), fp));
                marked = withValue(marked, p.type(), p.name(), m);
            }
            HttpRequestResponse sent = Net.send(api, marked);
            pause();
            HttpRequestResponse probeRr = null;
            if (probeOn) {
                HttpRequest pr = req;
                for (int i = 0; i < ps.size(); i++) {
                    String pm = Markers.marker();
                    trail.setProbe(seeds.get(i), pm);
                    pr = withValue(pr, ps.get(i).type(), ps.get(i).name(), Markers.probe(pm));
                }
                probeRr = Net.send(api, pr);
                pause();
            }
            HttpRequestResponse sentCopy = tempCopy(sent);
            HttpRequestResponse probeCopy = tempCopy(probeRr);
            for (Trail.Seed s : seeds) {
                evidence.put(s.id, new HttpRequestResponse[]{sentCopy, probeCopy});
                LinkedHashMap<String, HttpRequestResponse> msgs = new LinkedHashMap<>();
                if (sentCopy != null) msgs.put("Marked request", Issues.markRequest(sentCopy, s.marker));
                if (probeCopy != null && s.probe() != null) msgs.put("Probe request", Issues.markRequest(probeCopy, s.probe()));
                if (inputs != null) inputs.add(new Object[]{inputCounter.incrementAndGet(), s.method, s.url, s.param + " (" + s.paramType + ")",
                        s.marker, s.probe() == null ? "—" : s.probe(), sent == null ? "no response" : String.valueOf(Net.status(sent)), origin},
                        sent == null ? ResultsTable.YELLOW : null, msgs);
            }
            log("tracking " + seeds.size() + " input(s) of " + req.method() + " " + req.url());
            saveTrail();
            refreshTree();
            updateStats();
            if (refererOn) refetchReferer(req);
        } catch (Throwable t) {
            log("error tracking " + req.url() + ": " + t);
            api.logging().logToError(sw(t));
        }
    }

    private static HttpRequestResponse tempCopy(HttpRequestResponse rr) {
        if (rr == null) return null;
        try { return rr.copyToTempFile(); } catch (Throwable t) { return rr; }
    }

    /** The page a form was submitted from is the most common place its value shows up: fetch it once (GET). */
    private void refetchReferer(HttpRequest req) {
        String ref = req.headerValue("Referer");
        String origin = Net.origin(req);
        if (Text.isBlank(ref) || !(ref.startsWith(origin + "/") || ref.equals(origin))) return;
        if (UNSAFE_GET.matcher(ref).find() || !Markers.tokens(ref).isEmpty()) return;
        if (scopeOn && !api.scope().isInScope(ref)) return;
        String path = ref.substring(origin.length());
        if (path.isEmpty()) path = "/";
        StringBuilder raw = new StringBuilder("GET " + path + " HTTP/1.1\r\nHost: " + req.headerValue("Host") + "\r\n");
        for (String h : List.of("Cookie", "Authorization", "User-Agent")) {
            String v = req.headerValue(h);
            if (v != null) raw.append(h).append(": ").append(v).append("\r\n");
        }
        raw.append("\r\n");
        HttpRequestResponse rr = Net.send(api, HttpRequest.httpRequest(req.httpService(), raw.toString()));
        pause();
        if (Net.ok(rr)) scan(rr.request(), rr.response(), "Referer re-check");
    }

    /** Auto-tracking (opt-in): a Proxy form submission is replayed once per endpoint with markers. */
    private void autoTrack(HttpRequest req, HttpResponse resp) {
        String m = req.method().toUpperCase(Locale.ROOT);
        if (!m.equals("POST") && !m.equals("PUT") && !m.equals("PATCH")) return;
        if (!api.scope().isInScope(req.url())) return;
        if (!Markers.tokens(req.toString()).isEmpty()) return;
        List<ParsedHttpParameter> ps = candidates(req, null);
        if (ps.isEmpty()) return;
        List<String> names = new ArrayList<>();
        for (ParsedHttpParameter p : ps) names.add(paramKey(p));
        Collections.sort(names);
        String sig = m + " " + Net.origin(req) + req.pathWithoutQuery() + " " + names;
        if (autoTracked.get() >= autoLimit || !autoSignatures.add(sig)) return;
        autoTracked.incrementAndGet();
        track(HttpRequestResponse.httpRequestResponse(req, resp), null, "auto");
    }

    // ------------------------------------------------------------------ sink discovery

    /** Searches one response for live markers and records every sink. Runs on the worker pool. */
    void scan(HttpRequest req, HttpResponse resp, String via) {
        if (req == null || resp == null || trail.isEmpty()) return;
        if (scopeOn && !api.scope().isInScope(req.url())) return;
        String reqText = req.toString();
        String body = resp.bodyToString();
        Map<Integer, Trail.Seed> seedsHit = new LinkedHashMap<>();
        Map<Integer, String[]> present = new LinkedHashMap<>(); // seed id -> [marker or null, probe or null]
        for (String tok : Markers.tokens(body)) {
            Trail.Ref ref = trail.lookup(tok);
            if (ref == null || reqText.contains(tok)) continue; // carried by this very request = reflection, not a sink
            seedsHit.put(ref.seed().id, ref.seed());
            present.computeIfAbsent(ref.seed().id, k -> new String[2])[ref.probe() ? 1 : 0] = tok;
        }
        List<Object[]> headerHits = new ArrayList<>(); // [seed, assessment, token]
        for (HttpHeader h : resp.headers()) {
            for (String tok : Markers.tokens(h.value())) {
                Trail.Ref ref = trail.lookup(tok);
                if (ref == null || reqText.contains(tok)) continue;
                headerHits.add(new Object[]{ref.seed(), Sinks.header(h.name(), h.value(), tok, ref.probe()), tok});
            }
        }
        if (seedsHit.isEmpty() && headerHits.isEmpty()) return;
        Sinks.Kind kind = Sinks.kind(resp.headerValue("Content-Type"), resp.headerValue("Content-Disposition"), req.path(), body);
        HttpRequestResponse sinkRr = HttpRequestResponse.httpRequestResponse(req, resp);
        for (Map.Entry<Integer, Trail.Seed> e : seedsHit.entrySet()) {
            String[] mp = present.get(e.getKey());
            for (Sinks.Assessment a : Sinks.analyze(kind, body, mp[0], mp[1]))
                record(e.getValue(), a, req, sinkRr, a.fromProbe() ? mp[1] : mp[0], via);
        }
        for (Object[] h : headerHits) record((Trail.Seed) h[0], (Sinks.Assessment) h[1], req, sinkRr, (String) h[2], via);
    }

    private void record(Trail.Seed seed, Sinks.Assessment a, HttpRequest req, HttpRequestResponse sinkRr, String token, String via) {
        String sinkUrl = req.url();
        int q = sinkUrl.indexOf('?');
        String sinkNoQuery = q < 0 ? sinkUrl : sinkUrl.substring(0, q);
        String viewer = Sinks.viewer(seed.fingerprint, fingerprint(req), req.pathWithoutQuery());
        String key = req.method() + " " + sinkNoQuery + "|" + a.key() + "|" + a.verdict().name();
        String label = a.verdict().label + " · " + req.method() + " " + sinkNoQuery + " · " + a.contextLabel() + " · " + viewer;
        if (!trail.addSink(seed, key, label)) return;
        HttpRequestResponse[] ev = evidence.get(seed.id);
        HttpRequestResponse marked = Issues.markResponse(tempCopy(sinkRr), token);
        LinkedHashMap<String, HttpRequestResponse> msgs = new LinkedHashMap<>();
        if (ev != null && ev[0] != null) msgs.put("Source: marked request", Issues.markRequest(ev[0], seed.marker));
        if (ev != null && ev[1] != null && seed.probe() != null) msgs.put("Source: probe request", Issues.markRequest(ev[1], seed.probe()));
        msgs.put("Sink: " + req.method() + " " + Text.truncate(req.pathWithoutQuery(), 60), marked);
        Color color = a.verdict().finding ? ResultsTable.RED : a.verdict() == Sinks.Verdict.UNTESTED ? ResultsTable.YELLOW : null;
        int n = sinkCounter.incrementAndGet();
        if (sinks != null) sinks.add(new Object[]{n, req.method() + " " + sinkUrl, seed.method + " " + seed.url,
                seed.param, a.contextLabel(), viewer, Markers.describe(a.survived()), a.verdict().label}, color, msgs);
        log("sink (" + via + "): " + seed.param + " of " + seed.method + " " + seed.url + " → " + label);
        if (a.verdict().finding) {
            findings.incrementAndGet();
            if (issuesOn) report(seed, a, req, marked, ev, viewer);
        }
        saveTrail();
        refreshTree();
        updateStats();
    }

    private void report(Trail.Seed seed, Sinks.Assessment a, HttpRequest req, HttpRequestResponse sinkRr, HttpRequestResponse[] ev, String viewer) {
        boolean csv = a.verdict() == Sinks.Verdict.CSV_INJECTION;
        String src = "<b>" + Text.html(seed.param) + "</b> of <b>" + Text.html(seed.method + " " + seed.url) + "</b>";
        String sink = "<b>" + Text.html(req.method() + " " + req.url()) + "</b>";
        String who = viewer.startsWith("other session")
                ? " The sink was viewed with <b>different credentials</b> than the ones that wrote the value"
                    + (viewer.contains("admin") ? ", on an <b>administrative page</b>" : "") + ", so the payload would reach another user."
                : viewer.contains("admin") ? " The sink is an <b>administrative page</b>." : "";
        String detail = "The value submitted in " + src + " is stored and later returned by " + sink + " in a <b>"
                + Text.html(a.contextLabel()) + "</b> context." + who + "<br><br>"
                + Text.html(a.reason()) + "<br><br>"
                + "Characters that survived unencoded at the sink: " + Issues.code(Markers.describe(a.survived())) + "<br>"
                + "Breaking out of this context needs: " + Issues.code(a.needs()) + "<br><br>"
                + "InputTrail wrote a unique marker into the input and found it in this later response, whose own request did not carry it, "
                + "so this is a stored (second-order) sink rather than an immediate reflection. The marked request, the inert character probe "
                + "and the sink response are attached as evidence.";
        String name, remediation, background;
        AuditIssueSeverity sev;
        AuditIssueConfidence conf;
        if (csv) {
            name = "CSV/formula injection sink";
            sev = AuditIssueSeverity.MEDIUM;
            conf = AuditIssueConfidence.FIRM;
            remediation = "When generating CSV or spreadsheet exports, neutralise every cell that begins with = + - @ tab or carriage return "
                    + "(for example prefix it with a single quote) and quote every cell. Apply this at export time to all user-controlled fields.";
            background = "CSV (formula) injection happens when user-supplied text is exported into a spreadsheet file unchanged. A cell that starts "
                    + "with = + - or @ is evaluated as a formula by Excel, LibreOffice or Google Sheets when another user opens the export, "
                    + "which can leak data from the sheet or abuse legacy features such as DDE.";
        } else {
            name = "Stored/second-order reflection (possible stored XSS)";
            sev = "High".equals(a.severity()) ? AuditIssueSeverity.HIGH : AuditIssueSeverity.MEDIUM;
            conf = a.verdict() == Sinks.Verdict.STORED_XSS ? AuditIssueConfidence.FIRM : AuditIssueConfidence.TENTATIVE;
            remediation = "Encode stored data for the context in which it is rendered (HTML entity encoding for HTML text and attributes, "
                    + "JavaScript string escaping inside scripts) at output time on every page that displays it, and add a restrictive Content-Security-Policy.";
            background = "Stored (second-order) cross-site scripting happens when input saved by one request is rendered unencoded by a different page, "
                    + "often one viewed by other users or administrators. Checks that only look at the immediate response miss it.";
        }
        HttpRequestResponse srcEv = ev == null || ev[0] == null ? null : Issues.markRequest(ev[0], seed.marker);
        HttpRequestResponse probeEv = ev == null || ev[1] == null || seed.probe() == null ? null : Issues.markRequest(ev[1], seed.probe());
        try {
            api.siteMap().add(Issues.issue(name, detail, remediation, background, sinkRr, sev, conf, srcEv, probeEv, sinkRr));
        } catch (Exception e) {
            // Community edition: issues are unavailable; the table still shows the result.
        }
    }

    // ------------------------------------------------------------------ explicit re-checks

    /** Re-requests in-scope GET pages of the site map for the tracked origins and scans them (explicit action). */
    void sweepSiteMap() {
        Workers.run(api, pool, this::doSweep);
    }

    private void doSweep() {
        Set<String> origins = trail.origins();
        if (origins.isEmpty()) { log("nothing tracked yet — track an input first."); return; }
        Map<String, HttpRequest> pages = new LinkedHashMap<>();
        int limit = sweepLimit;
        for (String origin : origins) {
            SiteMapFilter f = new SiteMapFilter() {
                @Override public boolean matches(SiteMapNode node) { return node.url().startsWith(origin + "/") || node.url().equals(origin); }
            };
            for (HttpRequestResponse rr : api.siteMap().requestResponses(f)) {
                if (pages.size() >= limit) break;
                HttpRequest r = rr.request();
                if (r == null || !r.method().equalsIgnoreCase("GET") || Net.isStatic(r)) continue;
                String u = r.url();
                if (pages.containsKey(u) || UNSAFE_GET.matcher(u).find() || !Markers.tokens(r.toString()).isEmpty()) continue;
                if (!api.scope().isInScope(u)) continue;
                pages.put(u, r);
            }
        }
        log("re-checking " + pages.size() + " page(s) for live markers.");
        recheck(new ArrayList<>(pages.values()), "site-map re-check");
    }

    private void recheck(List<HttpRequest> reqs, String via) {
        for (HttpRequest r : reqs) {
            if (Thread.currentThread().isInterrupted()) return;
            HttpRequestResponse rr = Net.send(api, r);
            pause();
            if (Net.ok(rr)) scan(rr.request(), rr.response(), via);
        }
    }

    // ------------------------------------------------------------------ Burp hooks

    private final class Watcher implements HttpHandler {
        @Override
        public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent request) {
            return RequestToBeSentAction.continueWith(request);
        }

        @Override
        public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived response) {
            try {
                // Only cheap checks here; the work runs on the pool. The extension scans its own requests inline.
                if (!response.toolSource().isFromTool(ToolType.EXTENSIONS)) {
                    HttpRequest req = response.initiatingRequest();
                    if (!trail.isEmpty() && response.contains(Markers.PREFIX, true)) {
                        String via = response.toolSource().toolType().toolName();
                        Workers.run(api, pool, () -> scan(req, response, via));
                    }
                    if (autoOn && response.toolSource().isFromTool(ToolType.PROXY))
                        Workers.run(api, pool, () -> autoTrack(req, response));
                }
            } catch (Throwable t) {
                api.logging().logToError("InputTrail handler: " + t, t);
            }
            return ResponseReceivedAction.continueWith(response);
        }
    }

    private final class Menu implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent event) {
            List<HttpRequestResponse> sel = new ArrayList<>(event.selectedRequestResponses());
            event.messageEditorRequestResponse().ifPresent(m -> sel.add(m.requestResponse()));
            sel.removeIf(rr -> rr == null || rr.request() == null);
            if (sel.isEmpty()) return List.of();
            List<Component> out = new ArrayList<>();
            if (sel.size() == 1) {
                HttpRequestResponse rr = sel.get(0);
                List<ParsedHttpParameter> all = candidates(rr.request(), null);
                Set<String> keys = new LinkedHashSet<>();
                for (ParsedHttpParameter p : rr.request().parameters()) keys.add(paramKey(p));
                List<ParsedHttpParameter> any = candidates(rr.request(), keys);
                if (!any.isEmpty()) {
                    JMenu menu = new JMenu("InputTrail: track this input");
                    if (!all.isEmpty()) {
                        JMenuItem it = new JMenuItem("InputTrail: track all parameters (" + all.size() + ")");
                        it.addActionListener(e -> Workers.run(api, pool, () -> track(rr, null, "manual")));
                        menu.add(it);
                        menu.addSeparator();
                    }
                    for (ParsedHttpParameter p : any) {
                        JMenuItem it = new JMenuItem("InputTrail: track '" + Text.truncate(p.name(), 40) + "' (" + p.type().name() + ")");
                        it.putClientProperty("html.disable", Boolean.TRUE);
                        String key = paramKey(p);
                        it.addActionListener(e -> Workers.run(api, pool, () -> track(rr, Set.of(key), "manual")));
                        menu.add(it);
                    }
                    out.add(menu);
                }
            } else {
                List<HttpRequestResponse> many = new ArrayList<>();
                for (HttpRequestResponse rr : sel) if (!candidates(rr.request(), null).isEmpty()) many.add(rr);
                if (!many.isEmpty()) {
                    JMenuItem it = new JMenuItem("InputTrail: track all parameters of " + many.size() + " requests");
                    it.addActionListener(e -> { for (HttpRequestResponse rr : many) Workers.run(api, pool, () -> track(rr, null, "manual")); });
                    out.add(it);
                }
            }
            List<HttpRequest> gets = new ArrayList<>();
            for (HttpRequestResponse rr : sel) if (rr.request().method().equalsIgnoreCase("GET")) gets.add(rr.request());
            if (!gets.isEmpty() && !trail.isEmpty()) {
                JMenuItem re = new JMenuItem("InputTrail: re-check " + (gets.size() == 1 ? "this page" : gets.size() + " pages") + " for markers");
                re.addActionListener(e -> Workers.run(api, pool, () -> recheck(gets, "manual re-check")));
                out.add(re);
            }
            return out;
        }
    }

    private void log(String s) { api.logging().logToOutput(NAME + ": " + s); }

    private static String sw(Throwable t) {
        java.io.StringWriter w = new java.io.StringWriter();
        t.printStackTrace(new java.io.PrintWriter(w));
        return w.toString();
    }
}
