package burp.jwt.harvester;

import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Thread-safe CSV writer.
 *
 * <p>Automatically writes the column header when creating a new file.
 * Each instance manages a single file; use one instance per output file.
 */
public final class CsvWriter {

    private static final String[] HEADER = {
            "timestamp", "project", "host", "tool",
            "algorithm", "source", "location", "flags", "token"
    };

    private final Path    file;
    private final ReentrantLock lock = new ReentrantLock();

    public CsvWriter(Path file) {
        this.file = file;
    }

    /**
     * Append one record to the CSV file.
     * Writes a header row automatically if the file does not yet exist or is empty.
     *
     * @throws IOException on any I/O failure
     */
    public void write(JwtRecord record) throws IOException {
        lock.lock();
        try {
            boolean writeHeader = !Files.exists(file) || Files.size(file) == 0;
            try (PrintWriter pw = openAppend()) {
                if (writeHeader) pw.println(rowOf(HEADER));
                pw.println(rowOf(
                        record.timestamp(),
                        record.project(),
                        record.host(),
                        record.tool(),
                        record.algorithm(),
                        record.source(),
                        record.location(),
                        String.join("; ", record.flags()),
                        record.token()
                ));
            }
        } finally {
            lock.unlock();
        }
    }

    // ---------------------------------------------------------------- internals

    private PrintWriter openAppend() throws IOException {
        return new PrintWriter(new OutputStreamWriter(
                Files.newOutputStream(file,
                        StandardOpenOption.CREATE,
                        StandardOpenOption.APPEND),
                StandardCharsets.UTF_8));
    }

    private static String rowOf(String... values) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < values.length; i++) {
            if (i > 0) sb.append(',');
            sb.append(escapeCsv(values[i]));
        }
        return sb.toString();
    }

    private static String escapeCsv(String value) {
        if (value == null) return "";
        if (value.contains(",") || value.contains("\"") || value.contains("\n")) {
            return '"' + value.replace("\"", "\"\"") + '"';
        }
        return value;
    }
}
