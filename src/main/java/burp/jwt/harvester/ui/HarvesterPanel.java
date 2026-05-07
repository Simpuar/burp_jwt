package burp.jwt.harvester.ui;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.handler.*;
import burp.api.montoya.http.message.HttpHeader;
import burp.jwt.harvester.CsvWriter;
import burp.jwt.harvester.JwtParser;
import burp.jwt.harvester.JwtRecord;

import javax.swing.*;
import javax.swing.event.ListSelectionEvent;
import javax.swing.event.ListSelectionListener;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.List;
import java.util.concurrent.locks.ReentrantLock;
import java.util.stream.Collectors;

/**
 * Main UI panel that also implements {@link HttpHandler}.
 *
 * <p>Thread safety:
 * <ul>
 *   <li>{@link #seenSigs}, {@link #totalCount}, {@link #hsCount}, {@link #algCounts}
 *       are guarded by {@link #lock}.</li>
 *   <li>{@link #enabledTools}, {@link #allWriter}, {@link #hsWriter},
 *       {@link #projectName} are {@code volatile} and replaced atomically.</li>
 *   <li>All Swing mutations happen via {@link SwingUtilities#invokeLater}.</li>
 * </ul>
 */
public class HarvesterPanel extends JPanel implements HttpHandler {

    // ---------------------------------------------------------------- constants

    private static final DateTimeFormatter TS_FMT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'Z'").withZone(ZoneOffset.UTC);

    private static final String[] VISIBLE_COLS = {
            "Time", "Project", "Host", "Tool", "Alg", "Source", "Flags", "Token preview"
    };

    /** Index of the hidden "full token" column in the TableModel. */
    private static final int MODEL_TOKEN_COL = VISIBLE_COLS.length;

    // ---------------------------------------------------------------- shared state

    private final MontoyaApi api;
    private final ReentrantLock lock = new ReentrantLock();
    private final Set<String>        seenSigs  = new HashSet<>();
    private int                      totalCount = 0;
    private int                      hsCount    = 0;
    private final Map<String, Integer> algCounts = new TreeMap<>();

    // ---------------------------------------------------------------- volatile config

    private volatile Set<ToolType> enabledTools =
            Collections.unmodifiableSet(EnumSet.of(ToolType.PROXY, ToolType.REPEATER));

    private volatile CsvWriter allWriter;
    private volatile CsvWriter hsWriter;
    private volatile String    projectName;

    // ---------------------------------------------------------------- UI refs

    private JTextField    tfAll, tfHs, tfProject;
    private JLabel        lblTotal, lblHs, lblAlgs;
    private DefaultTableModel tableModel;
    private JTable        table;
    private JTextArea     detailArea, logArea;
    private final Map<ToolType, JCheckBox> toolCheckboxes = new LinkedHashMap<>();

    // ====================================================================== constructor

    public HarvesterPanel(MontoyaApi api) {
        super(new BorderLayout(0, 6));
        this.api = api;

        String home = System.getProperty("user.home");
        Path   defAll = Paths.get(home, "jwt_all.csv");
        Path   defHs  = Paths.get(home, "jwt_hs.csv");

        this.allWriter   = new CsvWriter(defAll);
        this.hsWriter    = new CsvWriter(defHs);
        this.projectName = api.project().name();

        setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        buildUi(defAll, defHs);

        log("JWT Harvester loaded.  Project: " + projectName);
        log("  All JWTs  -> " + defAll);
        log("  HS* JWTs  -> " + defHs);
    }

    // ====================================================================== HttpHandler

    @Override
    public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent request) {
        if (enabledTools.contains(request.toolSource().toolType())) {
            String host = request.httpService().host();
            String tool = request.toolSource().toolType().toolName();
            scanHeaders(request.headers(), host, tool, "request");
            scan(request.bodyToString(), host, tool, "request", "body");
        }
        return RequestToBeSentAction.continueWith(request);
    }

    @Override
    public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived response) {
        if (enabledTools.contains(response.toolSource().toolType())) {
            String host = response.initiatingRequest().httpService().host();
            String tool = response.toolSource().toolType().toolName();
            scanHeaders(response.headers(), host, tool, "response");
            scan(response.bodyToString(), host, tool, "response", "body");
        }
        return ResponseReceivedAction.continueWith(response);
    }

    // ====================================================================== core logic

    private void scanHeaders(List<HttpHeader> headers, String host, String tool, String source) {
        String combined = headers.stream()
                .map(HttpHeader::value)
                .collect(Collectors.joining("\n"));
        scan(combined, host, tool, source, "header");
    }

    private void scan(String text, String host, String tool, String source, String location) {
        if (text == null || text.isEmpty()) return;
        for (JwtParser.Parsed parsed : JwtParser.findAll(text)) {
            process(parsed, host, tool, source, location);
        }
    }

    private void process(JwtParser.Parsed parsed, String host, String tool,
                         String source, String location) {

        // --- dedup + counters (under lock) ---
        int total, hs;
        Map<String, Integer> algSnap;

        lock.lock();
        try {
            if (seenSigs.contains(parsed.signature())) return;
            seenSigs.add(parsed.signature());

            String alg = parsed.alg();
            totalCount++;
            if (alg.startsWith("HS")) hsCount++;
            algCounts.merge(alg, 1, Integer::sum);

            total   = totalCount;
            hs      = hsCount;
            algSnap = new TreeMap<>(algCounts);
        } finally {
            lock.unlock();
        }

        // --- build record ---
        String        ts    = TS_FMT.format(ZonedDateTime.now(ZoneOffset.UTC));
        List<String>  flags = JwtParser.detectFlags(parsed.alg(), parsed.payloadJson());
        boolean       isHs  = parsed.alg().startsWith("HS");
        // Snapshot project name at capture time
        String        proj  = projectName;

        JwtRecord record = new JwtRecord(
                ts, proj, host, tool,
                parsed.alg(), source, location,
                flags, parsed.token(),
                parsed.headerJson(), parsed.payloadJson()
        );

        // --- write files ---
        try {
            allWriter.write(record);
        } catch (Exception e) {
            log("[!] write error (all): " + e.getMessage());
        }
        if (isHs) {
            try {
                hsWriter.write(record);
            } catch (Exception e) {
                log("[!] write error (hs): " + e.getMessage());
            }
        }

        // --- update UI (EDT) ---
        updateTable(record, total, hs, algSnap);
        log(String.format("[+] %s | %s | %s | %s | %s...",
                parsed.alg(), tool, host, source,
                parsed.token().substring(0, Math.min(30, parsed.token().length()))));
    }

    // ====================================================================== UI updates

    private void updateTable(JwtRecord rec, int total, int hs, Map<String, Integer> algs) {
        String flagsStr = rec.flags().isEmpty() ? "-" : String.join("; ", rec.flags());
        String preview  = rec.token().length() > 65
                ? rec.token().substring(0, 65) + "..."
                : rec.token();

        Object[] row = {
                rec.timestamp(), rec.project(), rec.host(), rec.tool(),
                rec.algorithm(), rec.source(), flagsStr, preview,
                rec.token()   // hidden column — retrieved by the selection listener
        };

        SwingUtilities.invokeLater(() -> {
            tableModel.insertRow(0, row);
            lblTotal.setText("Total: " + total);
            lblHs.setText("HS*: " + hs);
            String algStr = algs.entrySet().stream()
                    .map(e -> e.getKey() + "=" + e.getValue())
                    .collect(Collectors.joining("  "));
            lblAlgs.setText("Algs:  " + (algStr.isEmpty() ? "—" : algStr));
        });
    }

    private void log(String msg) {
        String hms  = TS_FMT.format(ZonedDateTime.now(ZoneOffset.UTC)).substring(11, 19);
        String line = "[" + hms + "] " + msg + "\n";
        api.logging().logToOutput(line.stripTrailing());
        SwingUtilities.invokeLater(() -> {
            logArea.append(line);
            logArea.setCaretPosition(logArea.getDocument().getLength());
        });
    }

    // ====================================================================== UI build

    private void buildUi(Path defAll, Path defHs) {
        JPanel top = new JPanel();
        top.setLayout(new BoxLayout(top, BoxLayout.Y_AXIS));
        top.add(buildFilePanel(defAll, defHs));
        top.add(buildProjectPanel());
        top.add(buildToolPanel());
        add(top, BorderLayout.NORTH);

        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab("Tokens", buildTokensPanel());
        tabs.addTab("Log",    buildLogPanel());
        add(tabs, BorderLayout.CENTER);
    }

    // ---- file paths section -----------------------------------------------

    private JPanel buildFilePanel(Path defAll, Path defHs) {
        JPanel p = titledPanel("Output Files (CSV)");

        tfAll = new JTextField(defAll.toString(), 55);
        tfHs  = new JTextField(defHs.toString(),  55);

        JButton btnApply = new JButton("Apply");
        btnApply.setToolTipText("Apply new file paths without restarting");
        btnApply.addActionListener(e -> applyPaths());

        JButton btnClear = new JButton("Clear Cache");
        btnClear.setToolTipText("Forget seen signatures — same tokens will be captured again");
        btnClear.addActionListener(e -> clearCache());

        addRow(p, 0, new JLabel("All JWTs:"), tfAll, btnApply);
        addRow(p, 1, new JLabel("HS* JWTs:"), tfHs,  btnClear);
        return p;
    }

    // ---- project section --------------------------------------------------

    private JPanel buildProjectPanel() {
        JPanel p = titledPanel("Project");

        tfProject = new JTextField(projectName, 35);
        tfProject.setToolTipText("Written verbatim to every CSV row");

        JButton btnApply = new JButton("Apply");
        btnApply.addActionListener(e -> applyProject());

        JButton btnId = new JButton("Use Project ID");
        btnId.setToolTipText("Use the Burp project UUID as the name");
        btnId.addActionListener(e -> {
            String id = api.project().id();
            tfProject.setText(id);
            projectName = id;
            log("Project name set to ID: " + id);
        });

        GridBagConstraints gbc = defaultGbc();
        gbc.gridx = 0; gbc.gridy = 0;
        p.add(new JLabel("Project name (written to CSV):"), gbc);
        gbc.gridx = 1; gbc.fill = GridBagConstraints.HORIZONTAL; gbc.weightx = 1;
        p.add(tfProject, gbc);
        gbc.gridx = 2; gbc.fill = GridBagConstraints.NONE; gbc.weightx = 0;
        p.add(btnApply, gbc);
        gbc.gridx = 3;
        p.add(btnId, gbc);
        return p;
    }

    // ---- tool-filter section ----------------------------------------------

    private JPanel buildToolPanel() {
        JPanel p = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
        p.setBorder(BorderFactory.createTitledBorder(
                "Capture traffic from  " +
                "(keep \"Extender\" OFF to ignore tokens modified by other extensions)"
        ));

        record ToolDef(ToolType type, String label, boolean on) {}
        List<ToolDef> defs = List.of(
                new ToolDef(ToolType.PROXY,      "Proxy",     true),
                new ToolDef(ToolType.REPEATER,   "Repeater",  true),
                new ToolDef(ToolType.SCANNER,    "Scanner",   false),
                new ToolDef(ToolType.INTRUDER,   "Intruder",  false),
                new ToolDef(ToolType.SEQUENCER,  "Sequencer", false),
                new ToolDef(ToolType.EXTENSIONS, "Extender",  false)
        );

        for (ToolDef d : defs) {
            JCheckBox cb = new JCheckBox(d.label(), d.on());
            cb.addActionListener(e -> rebuildToolFilter());
            toolCheckboxes.put(d.type(), cb);
            p.add(cb);
        }
        return p;
    }

    // ---- tokens tab -------------------------------------------------------

    private Component buildTokensPanel() {
        // Stats bar
        JPanel statsBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 16, 4));
        statsBar.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, Color.LIGHT_GRAY));
        Font bold = new Font("SansSerif", Font.BOLD, 12);
        lblTotal = styledLabel("Total: 0", bold);
        lblHs    = styledLabel("HS*: 0",   bold);
        lblAlgs  = styledLabel("Algs:  —", bold);
        statsBar.add(lblTotal);
        statsBar.add(lblHs);
        statsBar.add(lblAlgs);

        // Table model: visible columns + 1 hidden "full token" column
        String[] allCols = Arrays.copyOf(VISIBLE_COLS, VISIBLE_COLS.length + 1);
        allCols[MODEL_TOKEN_COL] = "_token";
        tableModel = new DefaultTableModel(0, allCols.length) {
            @Override public boolean isCellEditable(int row, int col) { return false; }
        };
        tableModel.setColumnIdentifiers(allCols);

        table = new JTable(tableModel);
        table.setAutoResizeMode(JTable.AUTO_RESIZE_LAST_COLUMN);
        table.setFillsViewportHeight(true);
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);

        // Hide column from view while keeping it in the model
        table.getColumnModel().removeColumn(
                table.getColumnModel().getColumn(MODEL_TOKEN_COL)
        );

        int[] widths = {85, 90, 140, 70, 60, 65, 130, 0};
        for (int i = 0; i < widths.length; i++) {
            if (widths[i] > 0) table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        }

        // Decode pane
        detailArea = new JTextArea(9, 60);
        detailArea.setEditable(false);
        detailArea.setFont(new Font("Monospaced", Font.PLAIN, 11));
        detailArea.setText("Select a row to inspect the decoded JWT.");

        table.getSelectionModel().addListSelectionListener(new ListSelectionListener() {
            @Override
            public void valueChanged(ListSelectionEvent e) {
                if (e.getValueIsAdjusting()) return;
                int row = table.getSelectedRow();
                if (row < 0) return;
                String token = (String) tableModel.getValueAt(row, MODEL_TOKEN_COL);
                JwtParser.parse(token).ifPresentOrElse(
                        p -> detailArea.setText(
                                JwtParser.prettyPrint(p.headerJson(), p.payloadJson())),
                        () -> detailArea.setText("Could not decode token.")
                );
                detailArea.setCaretPosition(0);
            }
        });

        JPanel tableWrap = new JPanel(new BorderLayout());
        tableWrap.add(statsBar,                    BorderLayout.NORTH);
        tableWrap.add(new JScrollPane(table),      BorderLayout.CENTER);

        JSplitPane split = new JSplitPane(
                JSplitPane.VERTICAL_SPLIT,
                tableWrap,
                new JScrollPane(detailArea)
        );
        split.setResizeWeight(0.72);
        split.setOneTouchExpandable(true);
        return split;
    }

    // ---- log tab ----------------------------------------------------------

    private Component buildLogPanel() {
        logArea = new JTextArea();
        logArea.setEditable(false);
        logArea.setFont(new Font("Monospaced", Font.PLAIN, 11));
        return new JScrollPane(logArea);
    }

    // ====================================================================== button handlers

    private void applyPaths() {
        Path newAll = Paths.get(tfAll.getText().strip());
        Path newHs  = Paths.get(tfHs.getText().strip());
        allWriter = new CsvWriter(newAll);
        hsWriter  = new CsvWriter(newHs);
        log("Paths updated  all=" + newAll + " | hs=" + newHs);
    }

    private void applyProject() {
        String name = tfProject.getText().strip();
        projectName = name.isEmpty() ? "burp_project" : name;
        log("Project name set to: " + projectName);
    }

    private void clearCache() {
        lock.lock();
        int n;
        try {
            n = seenSigs.size();
            seenSigs.clear();
        } finally {
            lock.unlock();
        }
        log("Signature cache cleared (" + n + " entries removed).");
    }

    private void rebuildToolFilter() {
        Set<ToolType> next = EnumSet.noneOf(ToolType.class);
        toolCheckboxes.forEach((type, cb) -> { if (cb.isSelected()) next.add(type); });
        enabledTools = Collections.unmodifiableSet(next);
        String names = toolCheckboxes.entrySet().stream()
                .filter(e -> e.getValue().isSelected())
                .map(e -> e.getKey().toolName())
                .collect(Collectors.joining(", "));
        log("Tool filter: " + (names.isEmpty() ? "(none)" : names));
    }

    // ====================================================================== layout helpers

    private static JPanel titledPanel(String title) {
        JPanel p = new JPanel(new GridBagLayout());
        p.setBorder(BorderFactory.createTitledBorder(title));
        return p;
    }

    private static GridBagConstraints defaultGbc() {
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(3, 5, 3, 5);
        gbc.anchor = GridBagConstraints.WEST;
        return gbc;
    }

    /** Add a label + text-field + button row to a GridBagLayout panel. */
    private static void addRow(JPanel p, int row, JLabel label, JTextField field, JButton btn) {
        GridBagConstraints gbc = defaultGbc();
        gbc.gridy = row;

        gbc.gridx = 0; gbc.fill = GridBagConstraints.NONE; gbc.weightx = 0;
        p.add(label, gbc);

        gbc.gridx = 1; gbc.fill = GridBagConstraints.HORIZONTAL; gbc.weightx = 1;
        p.add(field, gbc);

        gbc.gridx = 2; gbc.fill = GridBagConstraints.NONE; gbc.weightx = 0;
        p.add(btn, gbc);
    }

    private static JLabel styledLabel(String text, Font font) {
        JLabel lbl = new JLabel(text);
        lbl.setFont(font);
        return lbl;
    }
}
