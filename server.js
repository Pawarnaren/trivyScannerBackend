const express = require("express");
const { execFile } = require("child_process");
const { corsMiddleware } = require("./cors");
const { startKeepAlive } = require("./keepAlive");
const { promisify } = require("util");
const crypto = require("crypto");
const fs = require("fs");
const os = require("os");
const path = require("path");
const ExcelJS = require("exceljs");

const execFileAsync = promisify(execFile);

function resolveBinary(name, envVar) {
  if (process.env[envVar]) return process.env[envVar];

  const candidates = [
    path.join(os.homedir(), ".local", "bin", name),
    `/usr/local/bin/${name}`,
    `/usr/bin/${name}`,
    `/snap/bin/${name}`,
  ];

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) return candidate;
  }

  return name;
}

const TRIVY_BIN = resolveBinary("trivy", "TRIVY_PATH");
const DOCKER_BIN = resolveBinary("docker", "DOCKER_PATH");
const SCAN_HISTORY_DIR =
  process.env.SCAN_HISTORY_DIR || path.join(__dirname, "data");
const SCAN_HISTORY_FILE =
  process.env.SCAN_HISTORY_PATH ||
  path.join(SCAN_HISTORY_DIR, "scan-history.json");
const MAX_SCAN_HISTORY = 20;

const LOG_LEVELS = { debug: 0, info: 1, warn: 2, error: 3 };
const CURRENT_LOG_LEVEL =
  LOG_LEVELS[process.env.LOG_LEVEL?.toLowerCase()] ?? LOG_LEVELS.info;

const log = {
  debug: (message, meta = {}) => writeLog("debug", message, meta),
  info: (message, meta = {}) => writeLog("info", message, meta),
  warn: (message, meta = {}) => writeLog("warn", message, meta),
  error: (message, meta = {}) => writeLog("error", message, meta),
};

function writeLog(level, message, meta) {
  if (LOG_LEVELS[level] < CURRENT_LOG_LEVEL) return;

  const entry = {
    timestamp: new Date().toISOString(),
    level,
    message,
    ...meta,
  };

  const line = JSON.stringify(entry);
  if (level === "error") {
    console.error(line);
  } else if (level === "warn") {
    console.warn(line);
  } else {
    console.log(line);
  }
}

function runCommand(command, args, options = {}) {
  const { label = command, timeout = 300_000, env } = options;
  const startedAt = Date.now();

  log.debug("Running command", { label, command, args });

  return execFileAsync(command, args, {
    maxBuffer: 50 * 1024 * 1024,
    timeout,
    env: env ? { ...process.env, ...env } : undefined,
  })
    .then(({ stdout, stderr }) => {
      log.info("Command completed", {
        label,
        durationMs: Date.now() - startedAt,
        stdoutBytes: stdout?.length ?? 0,
        stderrBytes: stderr?.length ?? 0,
      });
      if (stderr?.trim()) {
        log.debug("Command stderr", { label, stderr: stderr.trim() });
      }
      return { stdout, stderr };
    })
    .catch((error) => {
      log.error("Command failed", {
        label,
        durationMs: Date.now() - startedAt,
        exitCode: error.code,
        signal: error.signal,
        stderr: error.stderr?.trim() || undefined,
        stdout: error.stdout?.trim() || undefined,
        message: error.message,
      });
      throw error;
    });
}

const app = express();
app.use(corsMiddleware);
app.use(express.json());

app.use((req, res, next) => {
  const startedAt = Date.now();
  const requestId = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
  req.requestId = requestId;

  log.info("Incoming request", {
    requestId,
    method: req.method,
    path: req.path,
  });

  res.on("finish", () => {
    log.info("Request completed", {
      requestId,
      method: req.method,
      path: req.path,
      statusCode: res.statusCode,
      durationMs: Date.now() - startedAt,
    });
  });

  next();
});

function flattenVulnerabilities(scanData) {
  return (scanData.Results ?? []).flatMap(
    (result) => result.Vulnerabilities || [],
  );
}

function countSeverities(vulnerabilities) {
  return vulnerabilities.reduce(
    (counts, vuln) => {
      const severity = vuln.Severity || "UNKNOWN";
      counts[severity] = (counts[severity] || 0) + 1;
      return counts;
    },
    { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 },
  );
}

function escapeCsv(value) {
  const text = String(value ?? "");
  if (/[",\n\r]/.test(text)) {
    return `"${text.replace(/"/g, '""')}"`;
  }
  return text;
}

function ensureHistoryStorage() {
  if (!fs.existsSync(SCAN_HISTORY_DIR)) {
    fs.mkdirSync(SCAN_HISTORY_DIR, { recursive: true });
  }

  if (!fs.existsSync(SCAN_HISTORY_FILE)) {
    fs.writeFileSync(SCAN_HISTORY_FILE, "[]\n", "utf8");
  }
}

function migrateLegacyHistoryFile() {
  const legacyFile = path.join(__dirname, "scan-history.json");
  if (
    legacyFile !== SCAN_HISTORY_FILE &&
    fs.existsSync(legacyFile) &&
    !fs.existsSync(SCAN_HISTORY_FILE)
  ) {
    fs.copyFileSync(legacyFile, SCAN_HISTORY_FILE);
    log.info("Migrated legacy scan history file", {
      from: legacyFile,
      to: SCAN_HISTORY_FILE,
    });
  }
}

function loadScanHistory() {
  try {
    ensureHistoryStorage();
    migrateLegacyHistoryFile();

    const raw = fs.readFileSync(SCAN_HISTORY_FILE, "utf8");
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.slice(0, MAX_SCAN_HISTORY) : [];
  } catch (error) {
    log.warn("Failed to load scan history, starting fresh", {
      file: SCAN_HISTORY_FILE,
      message: error.message,
    });
    return [];
  }
}

function saveScanHistory(entries) {
  ensureHistoryStorage();

  const trimmed = entries.slice(0, MAX_SCAN_HISTORY);
  const payload = `${JSON.stringify(trimmed, null, 2)}\n`;
  const tempFile = `${SCAN_HISTORY_FILE}.${process.pid}.tmp`;

  try {
    fs.writeFileSync(tempFile, payload, "utf8");
    fs.renameSync(tempFile, SCAN_HISTORY_FILE);
    log.debug("Scan history persisted", {
      file: SCAN_HISTORY_FILE,
      entries: trimmed.length,
    });
  } catch (error) {
    log.error("Failed to persist scan history", {
      file: SCAN_HISTORY_FILE,
      message: error.message,
    });
    throw error;
  } finally {
    if (fs.existsSync(tempFile)) {
      fs.unlinkSync(tempFile);
    }
  }
}

function toHistorySummary(entry) {
  return {
    id: entry.id,
    scannedAt: entry.scannedAt,
    imageRef: entry.imageRef,
    source: entry.source,
    trivyVersion: entry.trivyVersion,
    severityCounts: entry.severityCounts,
    totalVulnerabilities: entry.totalVulnerabilities,
  };
}

function buildHistoryEntry(scanData, { imageRef, source }) {
  const vulnerabilities = flattenVulnerabilities(scanData).map((vuln) => ({
    VulnerabilityID: vuln.VulnerabilityID,
    PkgName: vuln.PkgName,
    InstalledVersion: vuln.InstalledVersion,
    FixedVersion: vuln.FixedVersion,
    Severity: vuln.Severity,
    Title: vuln.Title,
  }));

  return {
    id: crypto.randomUUID(),
    scannedAt: new Date().toISOString(),
    imageRef,
    source,
    trivyVersion: scanData.Trivy?.Version || null,
    severityCounts: countSeverities(vulnerabilities),
    totalVulnerabilities: vulnerabilities.length,
    vulnerabilities,
  };
}

function addScanToHistory(scanData, meta) {
  const entry = buildHistoryEntry(scanData, meta);
  const history = loadScanHistory();
  history.unshift(entry);
  saveScanHistory(history.slice(0, MAX_SCAN_HISTORY));
  log.info("Scan saved to history", {
    id: entry.id,
    imageRef: entry.imageRef,
    totalVulnerabilities: entry.totalVulnerabilities,
  });
  return entry;
}

function buildHistorySummaryCsv(entries) {
  const headers = [
    "Scanned At",
    "Image",
    "Source",
    "Trivy Version",
    "Critical",
    "High",
    "Medium",
    "Low",
    "Unknown",
    "Total",
  ];

  const rows = entries.map((entry) => [
    entry.scannedAt,
    entry.imageRef,
    entry.source,
    entry.trivyVersion || "",
    entry.severityCounts.CRITICAL || 0,
    entry.severityCounts.HIGH || 0,
    entry.severityCounts.MEDIUM || 0,
    entry.severityCounts.LOW || 0,
    entry.severityCounts.UNKNOWN || 0,
    entry.totalVulnerabilities,
  ]);

  return [headers, ...rows]
    .map((row) => row.map(escapeCsv).join(","))
    .join("\n");
}

function buildScanVulnerabilitiesCsv(entry) {
  const headers = [
    "Scanned At",
    "Image",
    "Vulnerability ID",
    "Severity",
    "Package",
    "Installed Version",
    "Fixed Version",
    "Title",
  ];

  const rows = (entry.vulnerabilities || []).map((vuln) => [
    entry.scannedAt,
    entry.imageRef,
    vuln.VulnerabilityID,
    vuln.Severity,
    vuln.PkgName,
    vuln.InstalledVersion,
    vuln.FixedVersion || "",
    vuln.Title || "",
  ]);

  return [headers, ...rows]
    .map((row) => row.map(escapeCsv).join(","))
    .join("\n");
}

const DOCKER_HUB_API = "https://hub.docker.com/v2";

function splitRegistryHost(input) {
  let registry = null;
  let remainder = input;

  const registryMatch = remainder.match(/^([a-z0-9.-]+(?::\d+)?)\/(.+)$/i);
  if (
    registryMatch &&
    (registryMatch[1].includes(".") ||
      registryMatch[1].includes(":") ||
      registryMatch[1] === "localhost")
  ) {
    registry = registryMatch[1];
    remainder = registryMatch[2];
  }

  return { registry, remainder };
}

function splitImageTag(remainder) {
  const lastColon = remainder.lastIndexOf(":");
  const lastSlash = remainder.lastIndexOf("/");

  if (lastColon > lastSlash) {
    return {
      repo: remainder.slice(0, lastColon),
      tag: remainder.slice(lastColon + 1),
    };
  }

  return { repo: remainder, tag: null };
}

function parseRepositoryInput(input) {
  const trimmed = input.trim();
  if (!trimmed) {
    throw new Error("Repository name is required.");
  }

  const { registry, remainder } = splitRegistryHost(trimmed);
  const { repo, tag } = splitImageTag(remainder);

  if (!repo || repo.includes(" ")) {
    throw new Error("Invalid repository format.");
  }

  const parts = repo.split("/").filter(Boolean);

  if (parts.length === 1) {
    const segment = parts[0];
    return {
      registry: registry || "docker.io",
      kind: "single",
      segment,
      tag: tag || "latest",
      officialRepository: `library/${segment}`,
      pullName: segment,
    };
  }

  const namespace = parts[0];
  const name = parts.slice(1).join("/");
  const hubRepo = `${namespace}/${name}`;
  const pullName = namespace === "library" ? name : hubRepo;

  return {
    registry: registry || "docker.io",
    kind: "repository",
    namespace,
    name,
    repository: hubRepo,
    pullName,
    tag: tag || "latest",
    imageRef: registry
      ? `${registry}/${pullName}:${tag || "latest"}`
      : `${pullName}:${tag || "latest"}`,
  };
}

function toScanImageRef(parsed, registryOverride) {
  const tag = parsed.tag || "latest";

  if (parsed.kind === "repository") {
    const pullName = parsed.pullName;
    return registryOverride
      ? `${registryOverride.replace(/\/$/, "")}/${parsed.repository}:${tag}`
      : `${pullName}:${tag}`;
  }

  return registryOverride
    ? `${registryOverride.replace(/\/$/, "")}/${parsed.officialRepository}:${tag}`
    : `${parsed.pullName}:${tag}`;
}

async function getDockerHubToken(username, password) {
  const tokenResponse = await fetch(`${DOCKER_HUB_API}/auth/token`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ identifier: username, secret: password }),
  });

  if (tokenResponse.ok) {
    const data = await tokenResponse.json();
    if (data.access_token) return data.access_token;
    if (data.token) return data.token;
  }

  const loginResponse = await fetch(`${DOCKER_HUB_API}/users/login/`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password }),
  });

  if (!loginResponse.ok) {
    throw new Error(
      "Docker Hub login failed. Check your username and password or access token.",
    );
  }

  const data = await loginResponse.json();
  if (!data.token) {
    throw new Error("Docker Hub login did not return a token.");
  }

  return data.token;
}

async function getDockerHubAuthToken(auth = {}) {
  if (!auth.username || !auth.password) {
    return null;
  }
  return getDockerHubToken(auth.username, auth.password);
}

function splitHubRepository(repository) {
  const [namespace, ...nameParts] = repository.split("/");
  if (!namespace || nameParts.length === 0) {
    throw new Error(
      `Invalid repository "${repository}". Use namespace/repository (e.g. caringdockers/carpl-frontend).`,
    );
  }

  return { namespace, name: nameParts.join("/") };
}

async function dockerHubRequest(path, { token } = {}) {
  const headers = { Accept: "application/json" };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  const response = await fetch(`${DOCKER_HUB_API}${path}`, { headers });

  if (response.status === 404) {
    return { ok: false, status: 404, data: null };
  }

  if (!response.ok) {
    const body = await response.text();
    throw new Error(
      `Docker Hub API error (${response.status}): ${body || response.statusText}`,
    );
  }

  return { ok: true, status: response.status, data: await response.json() };
}

function privateRepoHint(repository) {
  return `Repository "${repository}" was not found or is private. Use namespace/repository (e.g. caringdockers/carpl-frontend), add Docker Hub credentials, or type a tag manually and scan.`;
}

function getTagPushTime(item) {
  const timestamps = [];

  for (const value of [item.tag_last_pushed, item.last_updated]) {
    if (!value) continue;
    const time = new Date(value).getTime();
    if (!Number.isNaN(time)) timestamps.push(time);
  }

  for (const image of item.images ?? []) {
    if (!image.last_pushed) continue;
    const time = new Date(image.last_pushed).getTime();
    if (!Number.isNaN(time)) timestamps.push(time);
  }

  if (timestamps.length === 0) return null;
  return new Date(Math.max(...timestamps)).toISOString();
}

function sortByTimestampDesc(items, getTime) {
  return [...items].sort((a, b) => {
    const ta = getTime(a) ? new Date(getTime(a)).getTime() : 0;
    const tb = getTime(b) ? new Date(getTime(b)).getTime() : 0;
    if (tb !== ta) return tb - ta;
    return (a.name || "").localeCompare(b.name || "", undefined, {
      sensitivity: "base",
      numeric: true,
    });
  });
}

async function fetchDockerHubTags(
  repository,
  page = 1,
  pageSize = 100,
  auth = {},
) {
  const token = await getDockerHubAuthToken(auth);
  const { namespace, name } = splitHubRepository(repository);

  const { ok, status, data } = await dockerHubRequest(
    `/namespaces/${encodeURIComponent(namespace)}/repositories/${encodeURIComponent(name)}/tags?page=${page}&page_size=${pageSize}`,
    { token },
  );

  if (!ok) {
    throw Object.assign(new Error(privateRepoHint(repository)), { status });
  }

  return {
    repository,
    tags: (data.results ?? []).map((item) => {
      const lastPushed = getTagPushTime(item);
      return {
        name: item.name,
        lastPushed,
        lastUpdated: lastPushed,
        fullSize: item.full_size,
      };
    }),
    nextPage: data.next ? page + 1 : null,
  };
}

function sortTagsByLastUpdated(tags) {
  return sortByTimestampDesc(tags, (tag) => tag.lastPushed || tag.lastUpdated);
}

async function fetchAllDockerHubTags(repository, auth = {}) {
  const all = [];
  let page = 1;

  while (page <= 100) {
    const result = await fetchDockerHubTags(repository, page, 100, auth);
    all.push(...result.tags);
    if (!result.nextPage) break;
    page = result.nextPage;
  }

  return sortTagsByLastUpdated(all);
}

async function fetchNamespaceRepositories(
  namespace,
  page = 1,
  pageSize = 100,
  auth = {},
) {
  const token = await getDockerHubAuthToken(auth);

  const { ok, data } = await dockerHubRequest(
    `/namespaces/${encodeURIComponent(namespace)}/repositories?page=${page}&page_size=${pageSize}`,
    { token },
  );

  if (!ok) {
    return { repositories: [], requiresAuth: !token };
  }

  const repositories = (data.results ?? []).map((item) => ({
    name: item.name,
    fullName: `${namespace}/${item.name}`,
    lastUpdated: item.last_updated,
    isPrivate: item.is_private,
  }));

  return {
    repositories,
    requiresAuth: repositories.length === 0 && !token,
    nextPage: data.next ? page + 1 : null,
  };
}

async function fetchAllNamespaceRepositories(namespace, auth = {}) {
  const all = [];
  let page = 1;
  let requiresAuth = false;

  while (page <= 20) {
    const result = await fetchNamespaceRepositories(namespace, page, 100, auth);
    requiresAuth = result.requiresAuth;
    all.push(...result.repositories);
    if (!result.nextPage) break;
    page = result.nextPage;
  }

  return {
    repositories: sortByTimestampDesc(all, (repo) => repo.lastUpdated),
    requiresAuth,
  };
}

async function resolveDockerHubReference(input, auth = {}) {
  const parsed = parseRepositoryInput(input);

  if (parsed.kind === "repository") {
    return {
      type: "repository",
      repository: parsed.repository,
      imageRef: parsed.imageRef,
      defaultTag: parsed.tag,
    };
  }

  try {
    const official = await fetchDockerHubTags(
      parsed.officialRepository,
      1,
      1,
      auth,
    );
    return {
      type: "repository",
      repository: parsed.officialRepository,
      imageRef: `${parsed.pullName}:${parsed.tag}`,
      defaultTag: parsed.tag,
    };
  } catch (error) {
    if (error.status !== 404) {
      throw error;
    }
  }

  const namespaceResult = await fetchAllNamespaceRepositories(
    parsed.segment,
    auth,
  );

  if (namespaceResult.repositories.length > 0) {
    return {
      type: "namespace",
      namespace: parsed.segment,
      repositories: namespaceResult.repositories,
      hint: `Select a repository under the ${parsed.segment} organization.`,
    };
  }

  if (namespaceResult.requiresAuth) {
    return {
      type: "namespace",
      namespace: parsed.segment,
      repositories: [],
      requiresAuth: true,
      hint: `"${parsed.segment}" is a Docker Hub organization with private repositories. Add your Docker Hub username and access token, then click Load repositories.`,
    };
  }

  throw new Error(
    `"${parsed.segment}" was not found on Docker Hub. Enter organization/repository (e.g. caringdockers/carpl-frontend) or sign in to list private repositories.`,
  );
}

function buildTrivyArgs(targetImage, { username, password } = {}) {
  const args = ["image", "--format", "json", "--exit-code", "0", targetImage];

  if (username) {
    args.push("--username", username);
  }
  if (password) {
    args.push("--password", password);
  }

  return args;
}

async function runTrivyScan(targetImage, auth = {}, requestId) {
  log.info("Starting Trivy scan", {
    requestId,
    imageName: targetImage,
    hasRegistryAuth: Boolean(auth.username),
  });

  const { stdout } = await runCommand(
    TRIVY_BIN,
    buildTrivyArgs(targetImage, auth),
    { label: "trivy-scan", timeout: 600_000 },
  );

  const scanData = JSON.parse(stdout);
  const vulnCount = (scanData.Results ?? []).reduce(
    (total, result) => total + (result.Vulnerabilities?.length ?? 0),
    0,
  );

  log.info("Trivy scan completed", {
    requestId,
    imageName: targetImage,
    vulnerabilityCount: vulnCount,
  });

  return scanData;
}

function handleTrivyScanError(error, req, res, targetImage) {
  if (error.code === "ENOENT") {
    return res.status(500).json({
      error: "Trivy is not installed or not available on PATH.",
      details: "Install Trivy and ensure it is accessible to this process.",
    });
  }

  const details =
    error.stderr?.trim() ||
    error.stdout?.trim() ||
    error.message ||
    "Unknown error";

  if (error.stdout?.trim()) {
    try {
      const scanData = JSON.parse(error.stdout);
      log.warn("Trivy exited with error but produced valid JSON output", {
        requestId: req.requestId,
        imageName: targetImage,
        exitCode: error.code,
      });
      return res.json(scanData);
    } catch {
      // stdout was not valid JSON; fall through to error response
    }
  }

  res.status(500).json({
    error: "Trivy scan failed.",
    details,
    exitCode: error.code ?? null,
  });
}

app.get("/api/health", (req, res) => {
  res.json({ ok: true, timestamp: new Date().toISOString() });
});

// 1. Get a list of local Docker images (newest first)
app.get("/api/images", async (req, res) => {
  try {
    const { stdout } = await runCommand(
      DOCKER_BIN,
      ["images", "--format", "{{json .}}"],
      { label: "docker-images" },
    );

    const images = stdout
      .split("\n")
      .filter((line) => line.trim())
      .map((line) => {
        try {
          const item = JSON.parse(line);
          if (
            !item.Repository ||
            !item.Tag ||
            item.Repository === "<none>" ||
            item.Tag === "<none>"
          ) {
            return null;
          }
          return {
            ref: `${item.Repository}:${item.Tag}`,
            createdAt: item.CreatedAt,
          };
        } catch {
          return null;
        }
      })
      .filter(Boolean)
      .sort(
        (a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime(),
      );

    log.info("Docker images fetched", {
      requestId: req.requestId,
      count: images.length,
    });

    res.json({ images });
  } catch (error) {
    const details = error.stderr?.trim() || error.message;
    res.status(500).json({
      error: "Failed to fetch Docker images. Is Docker running?",
      details,
      exitCode: error.code ?? null,
    });
  }
});

// 2. List tags for a Docker Hub repository
async function handleRegistryTagsRequest(req, res, input) {
  const { repository, username, password } = input;

  if (!repository || typeof repository !== "string" || !repository.trim()) {
    return res.status(400).json({ error: "repository is required" });
  }

  const auth = {
    username: username?.trim() || undefined,
    password: password || undefined,
  };

  try {
    const resolved = await resolveDockerHubReference(repository.trim(), auth);

    if (resolved.type === "namespace") {
      log.info("Resolved Docker Hub namespace", {
        requestId: req.requestId,
        namespace: resolved.namespace,
        repositoryCount: resolved.repositories.length,
      });

      return res.json({
        registry: "docker.io",
        type: "namespace",
        namespace: resolved.namespace,
        repositories: resolved.repositories,
        requiresAuth: resolved.requiresAuth ?? false,
        hint: resolved.hint,
      });
    }

    log.info("Fetching Docker Hub tags", {
      requestId: req.requestId,
      repository: resolved.repository,
      authenticated: Boolean(auth.username),
    });

    const tags = await fetchAllDockerHubTags(resolved.repository, auth);

    log.info("Docker Hub tags fetched", {
      requestId: req.requestId,
      repository: resolved.repository,
      tagCount: tags.length,
    });

    res.json({
      registry: "docker.io",
      type: "repository",
      repository: resolved.repository,
      defaultTag: resolved.defaultTag,
      tags,
    });
  } catch (error) {
    log.error("Failed to fetch Docker Hub tags", {
      requestId: req.requestId,
      repository,
      message: error.message,
    });

    res.status(500).json({
      error: "Failed to fetch tags from Docker Hub.",
      details: error.message,
    });
  }
}

app.get("/api/registry/tags", async (req, res) => {
  await handleRegistryTagsRequest(req, res, req.query);
});

app.post("/api/registry/tags", async (req, res) => {
  await handleRegistryTagsRequest(req, res, req.body);
});

// 3. Trigger a Trivy scan on a local or registry image
app.post("/api/scan", async (req, res) => {
  const {
    imageName,
    source = "local",
    repository,
    tag,
    registry,
    username,
    password,
  } = req.body;

  let targetImage;
  let scanSource = source;

  try {
    if (scanSource === "registry") {
      const repoInput =
        repository?.trim() ||
        imageName?.trim() ||
        (tag ? `${repository}:${tag}` : "");

      if (!repoInput && !(repository?.trim() && tag?.trim())) {
        return res.status(400).json({
          error: "repository is required for registry scans",
        });
      }

      const combinedInput =
        repository?.trim() && tag?.trim() && !repository.includes(":")
          ? `${repository.trim()}:${tag.trim()}`
          : repoInput;

      const parsed = parseRepositoryInput(combinedInput);

      if (parsed.kind === "single") {
        return res.status(400).json({
          error: "Enter a full Docker Hub repository.",
          details: `Use namespace/repository (e.g. caringdockers/carpl-frontend), not just "${parsed.segment}".`,
        });
      }

      targetImage = registry?.trim()
        ? toScanImageRef(parsed, registry.trim())
        : toScanImageRef(parsed);

      log.info("Resolved registry image for scan", {
        requestId: req.requestId,
        input: combinedInput,
        targetImage,
        registry: parsed.registry,
      });
    } else {
      if (!imageName || typeof imageName !== "string" || !imageName.trim()) {
        log.warn("Scan rejected: missing image name", {
          requestId: req.requestId,
        });
        return res.status(400).json({ error: "Image name is required" });
      }

      targetImage = imageName.trim();
    }

    const scanData = await runTrivyScan(
      targetImage,
      { username: username?.trim(), password },
      req.requestId,
    );

    const historyEntry = addScanToHistory(scanData, {
      imageRef: targetImage,
      source: scanSource,
    });

    res.json({
      ...scanData,
      scanMeta: {
        source: scanSource,
        imageRef: targetImage,
        historyId: historyEntry.id,
      },
    });
  } catch (error) {
    handleTrivyScanError(error, req, res, targetImage);
  }
});

// 4. Export Scan Results to Excel
app.post("/api/export", async (req, res) => {
  const { vulnerabilities, imageName } = req.body;

  if (!Array.isArray(vulnerabilities)) {
    log.warn("Export rejected: invalid vulnerabilities payload", {
      requestId: req.requestId,
    });
    return res
      .status(400)
      .json({ error: "vulnerabilities must be a non-empty array" });
  }

  if (!imageName || typeof imageName !== "string") {
    return res.status(400).json({ error: "imageName is required" });
  }

  log.info("Exporting scan results", {
    requestId: req.requestId,
    imageName,
    vulnerabilityCount: vulnerabilities.length,
  });

  try {
    const workbook = new ExcelJS.Workbook();
    const worksheet = workbook.addWorksheet("Vulnerabilities");

    worksheet.columns = [
      { header: "Vulnerability ID", key: "id", width: 20 },
      { header: "Package", key: "pkg", width: 20 },
      { header: "Installed Version", key: "installed", width: 18 },
      { header: "Fixed Version", key: "fixed", width: 18 },
      { header: "Severity", key: "severity", width: 15 },
      { header: "Title", key: "title", width: 40 },
    ];

    worksheet.getRow(1).font = { bold: true, color: { argb: "FFFFFF" } };
    worksheet.getRow(1).fill = {
      type: "pattern",
      pattern: "solid",
      fgColor: { argb: "2F4F4F" },
    };

    vulnerabilities.forEach((vuln) => {
      worksheet.addRow({
        id: vuln.VulnerabilityID,
        pkg: vuln.PkgName,
        installed: vuln.InstalledVersion,
        fixed: vuln.FixedVersion || "N/A",
        severity: vuln.Severity,
        title: vuln.Title || "No description",
      });
    });

    const safeFileName = imageName.replace(/[^a-zA-Z0-9._-]/g, "-");

    res.setHeader(
      "Content-Type",
      "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    );
    res.setHeader(
      "Content-Disposition",
      `attachment; filename=trivy-scan-${safeFileName}.xlsx`,
    );

    await workbook.xlsx.write(res);
    res.end();

    log.info("Export completed", {
      requestId: req.requestId,
      imageName,
      fileName: `trivy-scan-${safeFileName}.xlsx`,
    });
  } catch (error) {
    log.error("Export failed", {
      requestId: req.requestId,
      imageName,
      message: error.message,
    });

    if (!res.headersSent) {
      res.status(500).json({
        error: "Failed to generate Excel export.",
        details: error.message,
      });
    }
  }
});

// 5. Scan history dashboard
app.get("/api/history", (req, res) => {
  const history = loadScanHistory();
  res.json({
    scans: history.map(toHistorySummary),
    maxEntries: MAX_SCAN_HISTORY,
  });
});

app.get("/api/history/export/csv", (req, res) => {
  const history = loadScanHistory();
  const csv = buildHistorySummaryCsv(history);

  res.setHeader("Content-Type", "text/csv; charset=utf-8");
  res.setHeader(
    "Content-Disposition",
    'attachment; filename="trivy-scan-history.csv"',
  );
  res.send(csv);
});

app.get("/api/history/:id/export/csv", (req, res) => {
  const entry = loadScanHistory().find((item) => item.id === req.params.id);
  if (!entry) {
    return res.status(404).json({ error: "Scan not found in history." });
  }

  const safeName = entry.imageRef.replace(/[^a-zA-Z0-9._-]/g, "-");
  const csv = buildScanVulnerabilitiesCsv(entry);

  res.setHeader("Content-Type", "text/csv; charset=utf-8");
  res.setHeader(
    "Content-Disposition",
    `attachment; filename="trivy-scan-${safeName}.csv"`,
  );
  res.send(csv);
});

app.get("/api/history/:id", (req, res) => {
  const entry = loadScanHistory().find((item) => item.id === req.params.id);
  if (!entry) {
    return res.status(404).json({ error: "Scan not found in history." });
  }
  res.json(entry);
});

const FRONTEND_DIST =
  process.env.FRONTEND_DIST || path.join(__dirname, "public");

if (fs.existsSync(FRONTEND_DIST)) {
  app.use(express.static(FRONTEND_DIST));

  app.get(/^(?!\/api\/).*/, (req, res, next) => {
    if (req.method !== "GET" && req.method !== "HEAD") {
      return next();
    }
    res.sendFile(path.join(FRONTEND_DIST, "index.html"));
  });

  log.info("Serving frontend static assets", { path: FRONTEND_DIST });
}

const PORT = process.env.PORT || 5001;
app.listen(PORT, () => {
  const historyCount = loadScanHistory().length;

  log.info("Backend scanning service started", {
    port: PORT,
    logLevel: Object.keys(LOG_LEVELS).find(
      (key) => LOG_LEVELS[key] === CURRENT_LOG_LEVEL,
    ),
    nodeVersion: process.version,
    trivyBin: TRIVY_BIN,
    dockerBin: DOCKER_BIN,
    scanHistoryFile: SCAN_HISTORY_FILE,
    scanHistoryCount: historyCount,
  });

  startKeepAlive({ port: PORT, log });
});
