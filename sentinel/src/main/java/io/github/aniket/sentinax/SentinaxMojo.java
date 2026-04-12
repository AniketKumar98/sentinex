package io.github.aniket.sentinax;

import org.apache.maven.plugin.AbstractMojo;
import org.apache.maven.plugin.MojoExecutionException;
import org.apache.maven.plugin.MojoFailureException;
import org.apache.maven.plugins.annotations.LifecyclePhase;
import org.apache.maven.plugins.annotations.Mojo;
import org.apache.maven.plugins.annotations.Parameter;
import org.apache.maven.project.MavenProject;
import org.eclipse.jgit.api.Git;
import org.eclipse.jgit.api.Status;
import org.eclipse.jgit.lib.Repository;
import org.eclipse.jgit.storage.file.FileRepositoryBuilder;
import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Instant;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

@Mojo(name = "analyze", defaultPhase = LifecyclePhase.VERIFY, threadSafe = true)
public class SentinaxMojo extends AbstractMojo {

    private static final long MAX_FILE_SIZE_BYTES = 50L * 1024L;
    private static final Pattern SEVERITY_PATTERN = Pattern.compile("\\b(CRITICAL|HIGH|MEDIUM|LOW)\\b");
    private static final String OPENAI_CHAT_COMPLETIONS_PATH = "/v1/chat/completions";
    private static final String OLLAMA_CHAT_PATH = "/api/chat";

    @Parameter(property = "sentinax.modelName", defaultValue = "llama3")
    private String modelName;

    @Parameter(property = "sentinax.baseUrl", defaultValue = "http://localhost:11434")
    private String baseUrl;

    @Parameter(property = "sentinax.provider", defaultValue = "AUTO")
    private String provider;

    @Parameter(property = "sentinax.apiKey")
    private String apiKey;

    @Parameter(property = "sentinax.timeoutSeconds", defaultValue = "120")
    private int timeoutSeconds;

    @Parameter(property = "sentinax.promptFolder", defaultValue = "${project.basedir}/prompts")
    private File promptFolder;

    @Parameter(property = "sentinax.mode", defaultValue = "FULL")
    private String mode;

    @Parameter(property = "sentinax.analysisRole", defaultValue = "security")
    private String analysisRole;

    @Parameter(property = "sentinax.severity", defaultValue = "CRITICAL")
    private String severity;

    @Parameter(defaultValue = "${project}", readonly = true, required = true)
    private MavenProject project;

    @Parameter(property = "sentinax.reportDirectory", defaultValue = "${project.build.directory}", required = true)
    private File reportDirectory;

    @Override
    public void execute() throws MojoExecutionException, MojoFailureException {
        Path promptPath = resolvePromptPath();
        String promptTemplate = readRequiredFile(promptPath, "analysis prompt");
        Severity failureThreshold = normalizeSeverityThreshold();
        List<Path> candidateFiles = selectCandidateFiles();
        List<Path> filesToAnalyze = candidateFiles.stream()
                .filter(this::isAnalyzableFile)
                .sorted(Comparator.comparing(Path::toString))
                .toList();

        getLog().info("Sentinax mode=" + normalizeMode()
                + ", fail threshold=" + failureThreshold
                + ", provider=" + normalizeProvider().name()
                + ", model=" + modelName
                + ", baseUrl=" + baseUrl
                + ", files selected=" + filesToAnalyze.size());

        if (filesToAnalyze.isEmpty()) {
            Path reportPath = writeHtmlReport(List.of(), promptPath, failureThreshold);
            getLog().info("Sentinax found no files to analyze. Report: " + reportPath);
            return;
        }

        ExecutorService executor = Executors.newFixedThreadPool(determineThreadCount());
        List<AnalysisResult> results;
        try {
            results = analyzeFiles(filesToAnalyze, promptTemplate, executor);
        }
        finally {
            executor.shutdown();
        }

        Path reportPath = writeHtmlReport(results, promptPath, failureThreshold);
        long failingCount = results.stream()
                .filter(result -> result.detectedSeverity().isAtLeast(failureThreshold))
                .count();

        getLog().info("Sentinax report written to " + reportPath);
        if (failingCount > 0) {
            throw new MojoFailureException("Sentinax detected " + failingCount
                    + " finding(s) at or above severity " + failureThreshold
                    + ". See report: " + reportPath);
        }
    }

    private List<AnalysisResult> analyzeFiles(List<Path> filesToAnalyze, String promptTemplate, ExecutorService executor)
            throws MojoExecutionException {
        List<CompletableFuture<AnalysisResult>> futures = filesToAnalyze.stream()
                .map(path -> CompletableFuture.supplyAsync(() -> analyzeSingleFile(path, promptTemplate), executor))
                .toList();

        try {
            return futures.stream().map(CompletableFuture::join).toList();
        }
        catch (CompletionException ex) {
            Throwable cause = ex.getCause() == null ? ex : ex.getCause();
            if (cause instanceof MojoExecutionException mojoExecutionException) {
                throw mojoExecutionException;
            }
            throw new MojoExecutionException("Sentinax analysis failed", cause);
        }
    }

    private AnalysisResult analyzeSingleFile(Path file, String promptTemplate) {
        String fileContent;
        try {
            // 1. Read the file
            fileContent = Files.readString(file, StandardCharsets.UTF_8);
        } catch (IOException ex) {
            throw new UncheckedIOException("Failed to read source file " + file, ex);
        }

        try {
            // 2. Make the HTTP request
            String response = requestCompletion(promptTemplate, buildUserPrompt(file, fileContent));
            String normalizedResponse = response == null ? "" : response;
            Severity detectedSeverity = detectSeverity(normalizedResponse);
            return new AnalysisResult(projectRelativePath(file), normalizedResponse, detectedSeverity, null);
        } catch (Exception ex) {
            // Now network/LLM errors will be reported correctly
            throw new CompletionException(new MojoExecutionException("LLM analysis request failed for file " + file, ex));
        }
    }

    private List<Path> selectCandidateFiles() throws MojoExecutionException {
        return switch (normalizeMode()) {
            case "FULL" -> scanFullSourceTree();
            case "DIFF" -> scanGitDiff();
            default -> throw new MojoExecutionException("Unsupported mode '" + mode + "'. Use FULL or DIFF.");
        };
    }

    private List<Path> scanFullSourceTree() throws MojoExecutionException {
        Path sourceRoot = project.getBasedir().toPath().resolve(Paths.get("src", "main", "java"));
        if (!Files.exists(sourceRoot)) {
            getLog().warn("Source root does not exist: " + sourceRoot);
            return List.of();
        }

        try (Stream<Path> stream = Files.walk(sourceRoot)) {
            return stream.filter(Files::isRegularFile).toList();
        }
        catch (IOException ex) {
            throw new MojoExecutionException("Failed to scan source tree " + sourceRoot, ex);
        }
    }

    private List<Path> scanGitDiff() throws MojoExecutionException {
        try (Repository repository = new FileRepositoryBuilder().findGitDir(project.getBasedir()).build();
             Git git = new Git(repository)) {
            Status status = git.status().call();
            Path repositoryRoot = repository.getWorkTree().toPath().toAbsolutePath().normalize();
            Path projectRoot = project.getBasedir().toPath().toAbsolutePath().normalize();

            Set<String> relativePaths = new LinkedHashSet<>();
            addAll(relativePaths, status.getAdded());
            addAll(relativePaths, status.getChanged());
            addAll(relativePaths, status.getModified());
            addAll(relativePaths, status.getUntracked());

            List<Path> files = new ArrayList<>();
            for (String relativePath : relativePaths) {
                Path candidate = repositoryRoot.resolve(relativePath).normalize();
                if (candidate.startsWith(projectRoot) && Files.isRegularFile(candidate)) {
                    files.add(candidate);
                }
            }
            return files;
        }
        catch (Exception ex) {
            throw new MojoExecutionException("Failed to inspect git changes for DIFF mode", ex);
        }
    }

    private boolean isAnalyzableFile(Path file) {
        try {
            if (!Files.isRegularFile(file)) {
                return false;
            }
            if (!file.toString().endsWith(".java")) {
                return false;
            }
            long size = Files.size(file);
            if (size > MAX_FILE_SIZE_BYTES) {
                getLog().debug("Skipping oversized file: " + file + " (" + size + " bytes)");
                return false;
            }
            return true;
        }
        catch (IOException ex) {
            getLog().warn("Skipping unreadable file: " + file + " due to " + ex.getMessage());
            return false;
        }
    }

    private Path resolvePromptPath() throws MojoExecutionException {
        if (promptFolder == null) {
            throw new MojoExecutionException("promptFolder must be configured");
        }
        Path folderPath = promptFolder.toPath().toAbsolutePath().normalize();
        if (!Files.isDirectory(folderPath)) {
            throw new MojoExecutionException("Prompt folder does not exist: " + folderPath);
        }
        Path promptPath = folderPath.resolve(analysisRole + ".txt");
        if (!Files.isRegularFile(promptPath)) {
            throw new MojoExecutionException("Prompt file not found for analysisRole '" + analysisRole + "': " + promptPath);
        }
        return promptPath;
    }

    private String readRequiredFile(Path path, String label) throws MojoExecutionException {
        try {
            return Files.readString(path, StandardCharsets.UTF_8);
        }
        catch (IOException ex) {
            throw new MojoExecutionException("Failed to read " + label + " from " + path, ex);
        }
    }

    private String requestCompletion(String systemPrompt, String userPrompt) throws Exception {
        return switch (normalizeProvider()) {
            case AUTO -> requestAuto(systemPrompt, userPrompt);
            case OPENAI_COMPATIBLE -> invokeOpenAiCompatible(systemPrompt, userPrompt);
            case OLLAMA -> invokeOllama(systemPrompt, userPrompt);
        };
    }

    private String requestAuto(String systemPrompt, String userPrompt) throws Exception {
        List<String> failures = new ArrayList<>();

        try {
            return invokeOpenAiCompatible(systemPrompt, userPrompt);
        }
        catch (IOException | InterruptedException ex) {
            throw ex;
        }
        catch (RuntimeException ex) {
            failures.add("OPENAI_COMPATIBLE: " + ex.getMessage());
        }

        try {
            return invokeOllama(systemPrompt, userPrompt);
        }
        catch (IOException | InterruptedException ex) {
            throw ex;
        }
        catch (RuntimeException ex) {
            failures.add("OLLAMA: " + ex.getMessage());
        }

        throw new IllegalStateException("Unable to connect to the configured LLM host using AUTO mode. " + String.join(" | ", failures));
    }

    private String invokeOpenAiCompatible(String systemPrompt, String userPrompt) throws IOException, InterruptedException {
        String responseBody = executeJsonPost(
                resolveEndpoint(OPENAI_CHAT_COMPLETIONS_PATH),
                buildOpenAiCompatibleRequest(systemPrompt, userPrompt)
        );
        String content = extractJsonStringValue(responseBody, "\"content\"");
        if (content == null || content.isBlank()) {
            throw new IllegalStateException("OPENAI_COMPATIBLE response did not contain choices[0].message.content");
        }
        return content;
    }

    private String invokeOllama(String systemPrompt, String userPrompt) throws IOException, InterruptedException {
        String responseBody = executeJsonPost(
                resolveEndpoint(OLLAMA_CHAT_PATH),
                buildOllamaRequest(systemPrompt, userPrompt)
        );
        String content = extractJsonStringValue(responseBody, "\"content\"");
        if (content == null || content.isBlank()) {
            throw new IllegalStateException("OLLAMA response did not contain message.content");
        }
        return content;
    }

    private String executeJsonPost(String endpoint, String requestBody) throws IOException, InterruptedException {
        HttpClient client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(timeoutSeconds))
                .build();

        HttpRequest.Builder requestBuilder = HttpRequest.newBuilder()
                .uri(URI.create(endpoint))
                .timeout(Duration.ofSeconds(timeoutSeconds))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(requestBody, StandardCharsets.UTF_8));

        if (apiKey != null && !apiKey.isBlank()) {
            requestBuilder.header("Authorization", "Bearer " + apiKey.trim());
        }

        HttpResponse<String> response = client.send(requestBuilder.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        if (response.statusCode() < 200 || response.statusCode() >= 300) {
            throw new IllegalStateException("HTTP " + response.statusCode() + " from " + endpoint + ": " + abbreviate(response.body(), 600));
        }
        return response.body();
    }

    private String buildOpenAiCompatibleRequest(String systemPrompt, String userPrompt) {
        return """
                {
                  "model": "%s",
                  "messages": [
                    { "role": "system", "content": "%s" },
                    { "role": "user", "content": "%s" }
                  ]
                }
                """.formatted(
                escapeJson(modelName),
                escapeJson(systemPrompt),
                escapeJson(userPrompt)
        );
    }

    private String buildOllamaRequest(String systemPrompt, String userPrompt) {
        return """
                {
                  "model": "%s",
                  "stream": false,
                  "messages": [
                    { "role": "system", "content": "%s" },
                    { "role": "user", "content": "%s" }
                  ]
                }
                """.formatted(
                escapeJson(modelName),
                escapeJson(systemPrompt),
                escapeJson(userPrompt)
        );
    }

    private String resolveEndpoint(String defaultPath) {
        if (baseUrl == null || baseUrl.isBlank()) {
            throw new IllegalStateException("sentinax.baseUrl must be configured");
        }

        String normalizedBaseUrl = baseUrl.trim();
        if (normalizedBaseUrl.endsWith(defaultPath)) {
            return normalizedBaseUrl;
        }
        if (normalizedBaseUrl.endsWith("/")) {
            return normalizedBaseUrl.substring(0, normalizedBaseUrl.length() - 1) + defaultPath;
        }
        return normalizedBaseUrl + defaultPath;
    }

    private String extractJsonStringValue(String json, String fieldName) {
        int searchStart = 0;
        while (true) {
            int fieldIndex = json.indexOf(fieldName, searchStart);
            if (fieldIndex < 0) {
                return null;
            }

            int colonIndex = json.indexOf(':', fieldIndex + fieldName.length());
            if (colonIndex < 0) {
                return null;
            }

            int valueStart = colonIndex + 1;
            while (valueStart < json.length() && Character.isWhitespace(json.charAt(valueStart))) {
                valueStart++;
            }
            if (valueStart >= json.length() || json.charAt(valueStart) != '"') {
                searchStart = valueStart;
                continue;
            }

            StringBuilder value = new StringBuilder();
            boolean escaped = false;
            for (int i = valueStart + 1; i < json.length(); i++) {
                char current = json.charAt(i);
                if (escaped) {
                    value.append(switch (current) {
                        case '"', '\\', '/' -> current;
                        case 'b' -> '\b';
                        case 'f' -> '\f';
                        case 'n' -> '\n';
                        case 'r' -> '\r';
                        case 't' -> '\t';
                        case 'u' -> decodeUnicodeEscape(json, i + 1);
                        default -> current;
                    });
                    if (current == 'u') {
                        i += 4;
                    }
                    escaped = false;
                    continue;
                }
                if (current == '\\') {
                    escaped = true;
                    continue;
                }
                if (current == '"') {
                    return value.toString();
                }
                value.append(current);
            }
            return null;
        }
    }

    private char decodeUnicodeEscape(String json, int hexStart) {
        if (hexStart + 4 > json.length()) {
            throw new IllegalStateException("Invalid unicode escape in response payload");
        }
        return (char) Integer.parseInt(json.substring(hexStart, hexStart + 4), 16);
    }

    private String abbreviate(String value, int maxLength) {
        if (value == null || value.length() <= maxLength) {
            return value;
        }
        return value.substring(0, maxLength) + "...";
    }

    private String buildUserPrompt(Path file, String fileContent) {
        return """
                Analyze the following Java file and return findings in concise bullet points.
                Start the response with exactly one line in this format: Severity: LOW|MEDIUM|HIGH|CRITICAL
                Choose the highest applicable severity for the file.
                Include the exact token CRITICAL_FAILURE if you detect a blocking issue.

                File: %s

                Source:
                ```java
                %s
                ```
                """.formatted(projectRelativePath(file), fileContent);
    }

    private Path writeHtmlReport(List<AnalysisResult> results, Path promptPath, Severity failureThreshold)
            throws MojoExecutionException {
        try {
            Files.createDirectories(reportDirectory.toPath());
            Path reportPath = reportDirectory.toPath().resolve("sentinax-report.html");
            String html = buildHtmlReport(results, promptPath, failureThreshold);
            Files.writeString(reportPath, html, StandardCharsets.UTF_8);
            return reportPath;
        }
        catch (IOException ex) {
            throw new MojoExecutionException("Failed to write Sentinax HTML report", ex);
        }
    }

    private String buildHtmlReport(List<AnalysisResult> results, Path promptPath, Severity failureThreshold) {
        long failingCount = results.stream()
                .filter(result -> result.detectedSeverity().isAtLeast(failureThreshold))
                .count();
        String rows = results.stream()
                .map(result -> toHtmlRow(result, failureThreshold))
                .collect(Collectors.joining(System.lineSeparator()));

        return """
                <!DOCTYPE html>
                <html lang="en">
                <head>
                    <meta charset="UTF-8">
                    <title>Sentinax Report</title>
                    <style>
                        body { font-family: Arial, sans-serif; margin: 2rem; color: #1f2937; }
                        table { border-collapse: collapse; width: 100%%; }
                        th, td { border: 1px solid #d1d5db; padding: 0.75rem; vertical-align: top; text-align: left; }
                        th { background: #f3f4f6; }
                        .critical { color: #991b1b; font-weight: 700; }
                        .medium { color: #92400e; font-weight: 700; }
                        .ok { color: #166534; font-weight: 700; }
                        pre { white-space: pre-wrap; margin: 0; font-family: Consolas, monospace; }
                    </style>
                </head>
                <body>
                    <h1>Sentinax Analysis Report</h1>
                    <p><strong>Project:</strong> %s</p>
                    <p><strong>Generated:</strong> %s</p>
                    <p><strong>Mode:</strong> %s</p>
                    <p><strong>Fail threshold:</strong> %s</p>
                    <p><strong>Prompt:</strong> %s</p>
                    <p><strong>Files analyzed:</strong> %d</p>
                    <p><strong>Findings at/above threshold:</strong> %d</p>
                    <table>
                        <thead>
                            <tr>
                                <th>File</th>
                                <th>Severity</th>
                                <th>Build impact</th>
                                <th>Findings</th>
                            </tr>
                        </thead>
                        <tbody>
                %s
                        </tbody>
                    </table>
                </body>
                </html>
                """.formatted(
                escapeHtml(project.getArtifactId()),
                escapeHtml(Instant.now().toString()),
                escapeHtml(normalizeMode()),
                escapeHtml(failureThreshold.name()),
                escapeHtml(promptPath.toString()),
                results.size(),
                failingCount,
                rows
        );
    }

    private String toHtmlRow(AnalysisResult result, Severity failureThreshold) {
        boolean failsBuild = result.detectedSeverity().isAtLeast(failureThreshold);
        String statusClass = result.detectedSeverity().cssClass();
        String statusText = result.detectedSeverity().name();
        String buildImpact = failsBuild ? "FAILS_BUILD" : "REPORT_ONLY";
        String findings = result.errorMessage() == null ? result.response() : "Execution error: " + result.errorMessage();
        return """
                            <tr>
                                <td>%s</td>
                                <td class="%s">%s</td>
                                <td class="%s">%s</td>
                                <td><pre>%s</pre></td>
                            </tr>
                """.formatted(
                escapeHtml(result.file()),
                statusClass,
                escapeHtml(statusText),
                failsBuild ? "critical" : "ok",
                escapeHtml(buildImpact),
                escapeHtml(findings)
        );
    }

    private Severity detectSeverity(String response) {
        if (response == null || response.isBlank()) {
            return Severity.LOW;
        }
        if (response.contains("CRITICAL_FAILURE")) {
            return Severity.CRITICAL;
        }

        Matcher matcher = SEVERITY_PATTERN.matcher(response.toUpperCase(Locale.ROOT));
        Severity highest = null;
        while (matcher.find()) {
            Severity candidate = Severity.valueOf(matcher.group(1));
            if (highest == null || candidate.isAtLeast(highest)) {
                highest = candidate;
            }
        }
        return highest == null ? Severity.LOW : highest;
    }

    private Severity normalizeSeverityThreshold() throws MojoExecutionException {
        try {
            return Severity.valueOf(severity == null ? "CRITICAL" : severity.trim().toUpperCase(Locale.ROOT));
        }
        catch (IllegalArgumentException ex) {
            throw new MojoExecutionException("Unsupported severity '" + severity
                    + "'. Use one of LOW, MEDIUM, HIGH, CRITICAL.", ex);
        }
    }

    private String projectRelativePath(Path file) {
        Path projectRoot = project.getBasedir().toPath().toAbsolutePath().normalize();
        Path absoluteFile = file.toAbsolutePath().normalize();
        return projectRoot.relativize(absoluteFile).toString().replace(File.separatorChar, '/');
    }

    private String escapeHtml(String value) {
        if (value == null) {
            return "";
        }
        return value
                .replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;");
    }

    private String escapeJson(String value) {
        if (value == null) {
            return "";
        }
        return value
                .replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\b", "\\b")
                .replace("\f", "\\f")
                .replace("\n", "\\n")
                .replace("\r", "\\r")
                .replace("\t", "\\t");
    }

    private void addAll(Set<String> target, Collection<String> values) {
        if (values != null) {
            target.addAll(values);
        }
    }

    private int determineThreadCount() {
        return Math.max(2, Runtime.getRuntime().availableProcessors());
    }

    private String normalizeMode() {
        return mode == null ? "FULL" : mode.trim().toUpperCase(Locale.ROOT);
    }

    private ProviderType normalizeProvider() throws MojoExecutionException {
        try {
            return ProviderType.valueOf(provider == null ? "AUTO" : provider.trim().toUpperCase(Locale.ROOT));
        }
        catch (IllegalArgumentException ex) {
            throw new MojoExecutionException("Unsupported provider '" + provider
                    + "'. Use one of AUTO, OPENAI_COMPATIBLE, OLLAMA.", ex);
        }
    }

    private record AnalysisResult(String file, String response, Severity detectedSeverity, String errorMessage) {
    }

    private enum Severity {
        LOW,
        MEDIUM,
        HIGH,
        CRITICAL;

        private boolean isAtLeast(Severity other) {
            return this.ordinal() >= other.ordinal();
        }

        private String cssClass() {
            return switch (this) {
                case LOW -> "ok";
                case MEDIUM -> "medium";
                case HIGH, CRITICAL -> "critical";
            };
        }
    }

    private enum ProviderType {
        AUTO,
        OPENAI_COMPATIBLE,
        OLLAMA
    }
}
