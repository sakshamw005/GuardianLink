import { useState } from "react";
import { Button } from "../components/ui/button";
import { Input } from "../components/ui/input";
import { ShieldIcon } from "./ShieldIcon";
import { ScanPhase, PhaseStatus } from "./ScanPhase";
import { RiskScore } from "./RiskScore";
import { Search, ExternalLink, AlertCircle, Settings, X, History, ChevronDown, ChevronUp } from "lucide-react";
import { motion, AnimatePresence } from "framer-motion";
import { ScanMetrics } from "../lib/types/ScanMetrics";
const BACKEND_URL = import.meta.env.VITE_API_BASE_URL;

interface PhaseResult {
  name: string;
  score: number;
  maxScore: number;
  status: "safe" | "warning" | "danger" | "skipped";
  error?: string;
  [key: string]: unknown;
}

interface URLScannerProps {
  onScanComplete: (metrics: ScanMetrics | null) => void;
}

interface ScanResponse {
  url: string;
  timestamp: string;
  phases: Record<string, PhaseResult>;
  totalScore: number;
  maxTotalScore: number;
  percentage: number;
  overallStatus: OverallStatus;
}

interface ScanResult {
  phase: string;
  status: PhaseStatus;
  score: number;
  maxScore: number;
  details?: string;
}
type OverallStatus = "safe" | "warning" | "danger" | "invalid" | "not_found" | "local";
interface ScanResponseFull {
  url: string;
  finalUrl?: string;
  redirected?: boolean;
  isLocal?: boolean;
  error?: string;
  message?: string;
  timestamp: string;
  phases: {
    [key: string]: {
      name: string;
      score: number;
      maxScore: number;
      status: "safe" | "warning" | "danger" | "skipped" | "local";
      error?: string;
      findings?: unknown[];
      hitCount?: number;
      details?: unknown;
      evidence?: unknown;
      reason?: string;
      threats?: string;
      [key: string]: unknown;
    };
  };
  totalScore: number;
  maxTotalScore: number;
  percentage: number;
  overallStatus: OverallStatus; 
}

interface ScanHistoryEntry {
  id: string;
  url: string;
  totalScore: number;
  response: ScanResponseFull;
}

const SCAN_PHASES = [
  { key: "virusTotal", name: "VirusTotal Analysis", description: "URL reputation analysis", maxScore: 25 },
  { key: "abuseIPDB", name: "AbuseIPDB Check", description: "IP threat intelligence", maxScore: 15 },
  { key: "ssl", name: "SSL Certificate", description: "Certificate validation", maxScore: 15 },
  { key: "domainAge", name: "Domain Analysis", description: "Domain pattern analysis", maxScore: 10 },
  { key: "content", name: "Content Analysis", description: "Phishing indicator scan", maxScore: 15 },
  { key: "redirects", name: "Redirect Analysis", description: "Redirect chain inspection", maxScore: 10 },
  { key: "securityHeaders", name: "Security Headers", description: "Header configuration check", maxScore: 10 },
  { key: "rdap", name: "RDAP Registry Lookup", description: "Domain registration intelligence", maxScore: 10 },
  { key: "feedReputation", name: "Feed Threat Intelligence", description: "Threat feed & IP check", maxScore: 25 },
  { key: "mlClassification", name: "Lexical ML Classifier", description: "URL lexical classification", maxScore: 10 },
  { key: "heuristics", name: "Heuristic Rules", description: "Behavioral & structural analysis", maxScore: 25 },
];

function getPhaseFindingsWithFallback(phase: {
  name?: string;
  score?: number;
  maxScore?: number;
  status?: string;
  findings?: unknown[];
}): unknown[] {
  const rawFindings = Array.isArray(phase.findings) ? [...phase.findings] : [];

  if (phase.status === "skipped") {
    if (rawFindings.length === 0) {
      return [`ℹ ${phase.name || "Check"} skipped — excluded from total score calculation`];
    }
    return rawFindings;
  }

  const hasDeduction =
    typeof phase.score === "number" &&
    typeof phase.maxScore === "number" &&
    phase.score < phase.maxScore;

  if (hasDeduction) {
    const hasNegativeFinding = rawFindings.some((f: any) => {
      if (f && typeof f === "object") return true;
      if (typeof f === "string") return /^[✗⚠]/.test(f) || !f.startsWith("✓");
      return false;
    });
    if (!hasNegativeFinding) {
      const lost = (phase.maxScore as number) - (phase.score as number);
      rawFindings.push(`⚠ ${lost} points deducted — inspect rule breakdown`);
    }
  } else if (rawFindings.length === 0) {
    rawFindings.push(`✓ ${phase.name || "Check"} passed with full score`);
  }

  return rawFindings;
}


// // Default to localhost, but can be configured
// const BACKEND_URL = "http://localhost:3001";

export function URLScanner({ onScanComplete }: URLScannerProps) {
  const [url, setUrl] = useState("");
  const [scanning, setScanning] = useState(false);
  const [scanComplete, setScanComplete] = useState(false);
  const [currentPhase, setCurrentPhase] = useState(-1);
  const [results, setResults] = useState<ScanResult[]>([]);
  const [totalScore, setTotalScore] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [backendConnected, setBackendConnected] = useState<boolean | null>(null);
  const [fullScanResponse, setFullScanResponse] = useState<ScanResponseFull | null>(null);
  const [scannedUrl, setScannedUrl] = useState<string>("");
  const [scanHistory, setScanHistory] = useState<ScanHistoryEntry[]>([]);
  const [expandedHistoryIds, setExpandedHistoryIds] = useState<Record<string, boolean>>({});
  const [localNotice, setLocalNotice] = useState<string | null>(null);

  const getOverallStatus = (score: number): "scanning" | "safe" | "warning" | "danger" => {
    if (scanning) return "scanning";
    if (score < 50) return "danger";
    if (score < 80) return "warning";
    return "safe";
  };

  const checkBackendHealth = async () => {
    try {
      const response = await fetch(`${BACKEND_URL}/api/health`);
      if (response.ok) {
        setBackendConnected(true);
        return true;
      }
      setBackendConnected(false);
      return false;
    } catch {
      setBackendConnected(false);
      return false;
    }
  };

  const performRealScan = async () => {
    const targetUrl = url.trim();
    if (!targetUrl) return;

    if (
      fullScanResponse &&
      fullScanResponse.overallStatus !== "invalid" &&
      fullScanResponse.overallStatus !== "local"
    ) {
      const archivedId = `${fullScanResponse.timestamp || Date.now()}-${scanHistory.length}`;
      setScanHistory((prev) => [
        {
          id: archivedId,
          url: scannedUrl || fullScanResponse.url,
          totalScore,
          response: fullScanResponse,
        },
        ...prev,
      ]);
    }

    onScanComplete(null);
    setScanning(true);
    setScanComplete(false);
    setResults([]);
    setCurrentPhase(-1);
    setTotalScore(0);
    setScannedUrl(targetUrl);
    setFullScanResponse(null);
    setError(null);
    setLocalNotice(null);

    // Check backend connection first
    const isConnected = await checkBackendHealth();
    if (!isConnected) {
      setError("Backend server not running. Start the server with: cd backend && npm start");
      setScanning(false);
      return;
    }

    // Animate through phases while waiting for results
    const phaseAnimation = async () => {
      for (let i = 0; i < SCAN_PHASES.length; i++) {
        setCurrentPhase(i);
        await new Promise(resolve => setTimeout(resolve, 300));
      }
    };

    try {
      // Start phase animation and API call in parallel
      const [scanResponse] = await Promise.all([
      fetch(`${BACKEND_URL}/api/scan`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ url: targetUrl }),
      }).then(async (res) => {
        const data = await res.json();

        if (data.overallStatus === "local") {
            setLocalNotice(
              data.message ||
              data.phases?.preflight?.reason ||
              "Local / Private Network URL — external threat checks skipped"
            );
            setTotalScore(100);
            setScanComplete(true);
            setFullScanResponse(data as ScanResponseFull);
            return null;
          }

        if (data.overallStatus === "not_found" || data.overallStatus === "invalid") {
            setError(
              data.error ||
              data.message ||
              data.phases?.reachability?.reason ||
              "The entered URL doesn't exist"
            );

            setScanning(false);
            setScanComplete(false);
            setCurrentPhase(-1);
            setResults([]);
            setTotalScore(0);
            setFullScanResponse(null);

            return null;
          }

        if (data.uiHint === "DNS_NOT_FOUND") {
          setError(
            `This site can’t be reached\n\n${data.details}\n\n${data.error}`
          );
          setScanning(false);
          setScanComplete(false);
          setCurrentPhase(-1);
          return null;
        }

        if (!res.ok) {
          throw new Error(`HTTP ${res.status}: ${res.statusText}`);
        }

        return data as ScanResponse;
      }),
      phaseAnimation(),
    ]);

    if (!scanResponse) {
      return;
    }

      // Process results
      const newResults: ScanResult[] = SCAN_PHASES.map(phase => {
        const phaseResult = scanResponse.phases[phase.key];
        if (!phaseResult) {
          return {
            phase: phase.name,
            status: "warning" as PhaseStatus,
            score: 0,
            maxScore: phase.maxScore,
          };
        }

        const status: PhaseStatus = 
          phaseResult.status === "skipped" ? "skipped" :
          phaseResult.status === "danger" ? "failed" :
          phaseResult.status === "warning" ? "warning" : "passed";

        return {
          phase: phase.name,
          status,
          score: phaseResult.score ?? 0,
          maxScore: phaseResult.maxScore ?? phase.maxScore,
        };
      });

      setResults(newResults);
      setTotalScore(scanResponse.percentage);
      setCurrentPhase(SCAN_PHASES.length);
      setScanComplete(true);
      setFullScanResponse(scanResponse as ScanResponseFull);
      const vtFindings = Array.isArray(scanResponse.phases.virusTotal?.findings) ? (scanResponse.phases.virusTotal!.findings as any[]) : [];

      const vtMalicious = vtFindings.filter(
        (f: any) => f.category === "malicious"
      ).length;

      const vtSuspicious = vtFindings.filter(
        (f: any) => f.category === "suspicious"
      ).length;

      const heuristicHits =
        typeof scanResponse.phases.heuristics?.hitCount === "number"
          ? scanResponse.phases.heuristics.hitCount
          : Array.isArray(scanResponse.phases.heuristics?.findings)
          ? (scanResponse.phases.heuristics!.findings as any[]).filter(
              (f: any) => typeof f === "object" || (typeof f === "string" && !f.startsWith("✓"))
            ).length
          : 0;


      const metrics: ScanMetrics = {
        riskScore: scanResponse.percentage,

        verdict:
          scanResponse.overallStatus === "danger"
            ? "danger"
            : scanResponse.overallStatus === "warning"
            ? "warning"
            : "safe",

        phases: [
          { name: "VirusTotal", score: scanResponse.phases.virusTotal?.score ?? 0, max: 25, skipped: scanResponse.phases.virusTotal?.status === "skipped" },
          { name: "AbuseIPDB", score: scanResponse.phases.abuseIPDB?.score ?? 0, max: 15, skipped: scanResponse.phases.abuseIPDB?.status === "skipped" },
          { name: "SSL", score: scanResponse.phases.ssl?.score ?? 0, max: 15, skipped: scanResponse.phases.ssl?.status === "skipped" },
          { name: "Domain", score: scanResponse.phases.domainAge?.score ?? 0, max: 10, skipped: scanResponse.phases.domainAge?.status === "skipped" },
          { name: "Content", score: scanResponse.phases.content?.score ?? 0, max: 15, skipped: scanResponse.phases.content?.status === "skipped" },
          { name: "Redirects", score: scanResponse.phases.redirects?.score ?? 0, max: 10, skipped: scanResponse.phases.redirects?.status === "skipped" },
          { name: "Headers", score: scanResponse.phases.securityHeaders?.score ?? 0, max: 10, skipped: scanResponse.phases.securityHeaders?.status === "skipped" },
          { name: "Heuristics", score: scanResponse.phases.heuristics?.score ?? 0, max: 25, skipped: scanResponse.phases.heuristics?.status === "skipped" }
        ],

        heuristics: {
          score: scanResponse.phases.heuristics?.score ?? 0,
          max: 25
        },

        signals: {
          vtMalicious,
          vtSuspicious,
          heuristicHits
        },

        riskTrend: [
          { label: "VT", value: scanResponse.phases.virusTotal?.score ?? 0 },
          { label: "AbuseIPDB", value: scanResponse.phases.abuseIPDB?.score ?? 0 },
          { label: "SSL", value: scanResponse.phases.ssl?.score ?? 0 },
          { label: "Content", value: scanResponse.phases.content?.score ?? 0 },
          { label: "Redirects", value: scanResponse.phases.redirects?.score ?? 0 },
          { label: "Heuristics", value: scanResponse.phases.heuristics?.score ?? 0 }
        ]
      };


      onScanComplete(metrics);

    } catch (err) {
      console.error("Scan error:", err);
      setError("Failed to complete scan. Check if backend server is running.");
    } finally {
      setScanning(false);
    }
  };

  const toggleHistoryItem = (id: string) => {
    setExpandedHistoryIds((prev) => ({
      ...prev,
      [id]: !prev[id],
    }));
  };

  const getPhaseStatus = (index: number): PhaseStatus => {
    if (results[index]) return results[index].status;
    if (index === currentPhase) return "running";
    if (index < currentPhase) return "passed";
    return "pending";
  };

  return (
    <div className="w-full max-w-4xl mx-auto">
      {/* Backend Status Indicator */}
      {backendConnected === false && (
        <motion.div
          initial={{ opacity: 0, y: -10 }}
          animate={{ opacity: 1, y: 0 }}
          className="glass-card p-4 mb-4 border-warning/50 bg-warning/10"
        >
          <div className="flex items-start gap-3">
            <Settings className="w-5 h-5 text-warning mt-0.5" />
            <div className="flex-1">
              <h4 className="font-semibold text-warning">Backend Server Required</h4>
              <p className="text-sm text-muted-foreground mt-1">
                To perform real security scans, run the local backend server:
              </p>
              <pre className="mt-2 p-2 bg-background/50 rounded text-xs font-mono overflow-x-auto">
                cd backend && npm install && npm start
              </pre>
            </div>
          </div>
        </motion.div>
      )}
      

      {/* URL Input Section */}
      <motion.div 
        className="glass-card p-6 mb-8"
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.5 }}
      >
        <form
          onSubmit={(e) => {
            e.preventDefault();
            performRealScan();
          }}
          className="flex flex-col sm:flex-row gap-4"
        >
          <div className="relative flex-1">
            <Input
              variant="url"
              type="url"
              placeholder="Enter URL to scan"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              disabled={scanning}
              className="pr-16"
            />
            {url && !scanning && (
              <button
                type="button"
                onClick={() => setUrl("")}
                aria-label="Clear URL"
                className="absolute right-11 top-1/2 -translate-y-1/2 p-1 text-muted-foreground hover:text-foreground transition-colors"
              >
                <X className="w-4 h-4" />
              </button>
            )}
            <ExternalLink className="absolute right-4 top-1/2 -translate-y-1/2 w-5 h-5 text-muted-foreground pointer-events-none" />
          </div>
          
          <Button
            type="submit"
            variant="hero"
            size="xl"
            disabled={!url.trim() || scanning}
            className="min-w-[160px]"
          >
            {scanning ? (
              <>
                <div className="w-5 h-5 border-2 border-current border-t-transparent rounded-full animate-spin" />
                Scanning...
              </>
            ) : (
              <>
                <Search className="w-5 h-5" />
                Scan URL
              </>
            )}
          </Button>
        </form>
      </motion.div>

      {/* Error Display */}
      <AnimatePresence>
        {error && (
          <motion.div
            initial={{ opacity: 0, y: -10 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -10 }}
            className="glass-card p-4 mb-8 border-danger/50 bg-danger/10"
          >
            <div className="flex items-center gap-3">
              <AlertCircle className="w-5 h-5 text-danger" />
              <p className="text-danger">{error}</p>
            </div>
          </motion.div>
        )}
      </AnimatePresence>

      {/* Local / Private Network Notice */}
      <AnimatePresence>
        {localNotice && (
          <motion.div
            initial={{ opacity: 0, y: -10 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -10 }}
            className="glass-card p-6 mb-8 border-primary/40 bg-primary/10"
          >
            <div className="flex items-start gap-3">
              <AlertCircle className="w-5 h-5 text-primary mt-0.5" />
              <div>
                <h4 className="font-semibold text-primary">Local / Private Network URL</h4>
                <p className="text-sm text-muted-foreground mt-1">{localNotice}</p>
              </div>
            </div>
          </motion.div>
        )}
      </AnimatePresence>

      {/* Results Section */}
      <AnimatePresence>
        {!error && !localNotice && (scanning || scanComplete) && fullScanResponse?.overallStatus !== "invalid" && fullScanResponse?.overallStatus !== "not_found" && fullScanResponse?.overallStatus !== "local" && (
          <motion.div
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -20 }}
            transition={{ duration: 0.5 }}
            className="grid grid-cols-1 lg:grid-cols-2 gap-8"
          >
            {/* Left: Score Display */}
            <div className="glass-card p-8 flex flex-col items-center justify-center">
              <div className="mb-6">
                <ShieldIcon 
                  status={scanning ? "scanning" : getOverallStatus(totalScore)} 
                  className="w-20 h-20"
                />
              </div>
              <RiskScore 
                score={totalScore} 
                status={getOverallStatus(totalScore)} 
              />
              
              {scanComplete && (
                <motion.div
                  initial={{ opacity: 0 }}
                  animate={{ opacity: 1 }}
                  transition={{ delay: 0.5 }}
                  className="mt-6 text-center"
                >
                  <p className="text-sm text-muted-foreground font-mono break-all">
                    {scannedUrl || fullScanResponse?.url || url}
                  </p>
                  {fullScanResponse?.redirected && fullScanResponse?.finalUrl && (
                    <p className="text-xs text-primary font-mono break-all mt-1">
                      Final destination: {fullScanResponse.finalUrl}
                    </p>
                  )}
                </motion.div>
              )}
            </div>

            {/* Right: Phase Progress */}
            <div className="glass-card p-6 overflow-y-auto max-h-[600px]">
              <h3 className="text-lg font-semibold mb-4 flex items-center gap-2">
                <span className="w-2 h-2 rounded-full bg-primary animate-pulse" />
                Security Analysis
              </h3>
              <div className="space-y-4">
                {SCAN_PHASES.map((phase, index) => {
                  const phaseResult = results[index];
                  return (
                    <motion.div
                      key={phase.key}
                      initial={{ opacity: 0, x: 20 }}
                      animate={{ opacity: 1, x: 0 }}
                      transition={{ duration: 0.3, delay: index * 0.05 }}
                      className="border border-border/30 rounded-lg p-3 bg-background/40 hover:border-primary/50 transition-colors"
                    >
                      {/* Phase Header */}
                      <div className="flex items-start justify-between mb-2">
                        <div className="flex-1">
                          <h4 className="font-semibold text-sm">{phase.name}</h4>
                          <p className="text-xs text-muted-foreground">{phase.description}</p>
                        </div>
                        {phaseResult && (
                          <div className={`text-xs font-bold px-2 py-1 rounded ${
                            phaseResult.status === 'passed' ? 'bg-safe/20 text-safe' :
                            phaseResult.status === 'warning' ? 'bg-warning/20 text-warning' :
                            phaseResult.status === 'failed' ? 'bg-destructive/20 text-destructive' :
                            phaseResult.status === 'skipped' ? 'bg-muted/30 text-muted-foreground' :
                            'bg-primary/20 text-primary'
                          }`}>
                            {phaseResult.status === 'passed' ? '✓ Pass' :
                             phaseResult.status === 'failed' ? '✗ Fail' :
                             phaseResult.status === 'warning' ? '⚠ Warn' :
                             phaseResult.status === 'skipped' ? 'ℹ Skip' : '→ Run'}
                          </div>
                        )}
                      </div>

                      {/* Score Bar */}
                      {phaseResult && (
                        <div className="mb-2">
                          <div className="flex justify-between items-center mb-1">
                            <span className="text-xs font-mono text-muted-foreground">
                              {phaseResult.status === 'skipped'
                                ? 'Skipped'
                                : `${phaseResult.score}/${phaseResult.maxScore}`}
                            </span>
                          </div>
                          <div className="w-full h-1.5 bg-background rounded-full overflow-hidden">
                            <motion.div
                              className={`h-full ${
                                phaseResult.status === 'passed' ? 'bg-safe' :
                                phaseResult.status === 'failed' ? 'bg-destructive' :
                                phaseResult.status === 'skipped' ? 'bg-muted-foreground/40' :
                                'bg-warning'
                              }`}
                              initial={{ width: 0 }}
                              animate={{ width: `${phaseResult.status === 'skipped' ? 0 : (phaseResult.score / phaseResult.maxScore) * 100}%` }}
                              transition={{ duration: 0.6, ease: 'easeOut' }}
                            />
                          </div>
                        </div>
                      )}

                      {/* Phase Status */}
                      <ScanPhase
                        name={phase.name}
                        description={phase.description}
                        status={getPhaseStatus(index)}
                        score={phaseResult?.score}
                        maxScore={phaseResult?.maxScore}
                      />
                    </motion.div>
                  );
                })}
              </div>
            </div>
          </motion.div>
        )}
      </AnimatePresence>

      {/* Detailed Results Section */}
      <AnimatePresence>
        {scanComplete && fullScanResponse && fullScanResponse.overallStatus !== "invalid" && fullScanResponse.overallStatus !== "not_found" && fullScanResponse.overallStatus !== "local" && (
          <motion.div
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.5, delay: 0.2 }}
            className="glass-card p-6 mt-8"
          >
            <h3 className="text-lg font-semibold mb-6">Detailed Security Findings</h3>
            
            {/* Phase Details */}
            <div className="space-y-4">
              {Object.entries(fullScanResponse.phases).map(
                ([key, phase]: [string, any]) => {
                  const normalizedFindings = getPhaseFindingsWithFallback(phase);
                  return (
                <motion.div
                  key={key}
                  initial={{ opacity: 0, y: 10 }}
                  animate={{ opacity: 1, y: 0 }}
                  transition={{ duration: 0.3 }}
                  className={`border rounded-lg p-4 ${
                    phase.status === 'safe' ? 'border-safe/30 bg-safe/5' :
                    phase.status === 'warning' ? 'border-warning/30 bg-warning/5' :
                    phase.status === 'skipped' ? 'border-border/50 bg-muted/10' :
                    'border-destructive/30 bg-destructive/5'
                  }`}
                >
                  <div className="flex items-center justify-between mb-3">
                    <div className="flex items-center gap-3">
                      <div className={`w-2 h-2 rounded-full ${
                        phase.status === 'safe' ? 'bg-safe' :
                        phase.status === 'warning' ? 'bg-warning' :
                        phase.status === 'skipped' ? 'bg-muted-foreground' :
                        'bg-destructive'
                      }`} />
                      <h4 className="font-semibold">{phase.name}</h4>
                    </div>
                    <span className={`text-sm font-mono ${
                      phase.status === 'safe' ? 'text-safe' :
                      phase.status === 'warning' ? 'text-warning' :
                      phase.status === 'skipped' ? 'text-muted-foreground' :
                      'text-destructive'
                    }`}>
                      {phase.status === 'skipped' ? 'Skipped' : `${phase.score}/${phase.maxScore}`}
                    </span>
                  </div>
                
        {/* Phase Findings — always rendered */}
        <div>
          <p className="font-semibold text-foreground mb-1">Findings:</p>
          <ul className="space-y-1 text-sm">
            {normalizedFindings.map((finding: any, idx: number) => {
              if (typeof finding === 'string') {
                const colorClass = finding.startsWith('✓')
                  ? 'text-safe'
                  : finding.startsWith('✗')
                  ? 'text-destructive'
                  : finding.startsWith('⚠')
                  ? 'text-warning'
                  : 'text-muted-foreground';
                return (
                  <li key={idx} className={colorClass}>
                    {finding}
                  </li>
                );
              }
              if (finding && finding.vendor && finding.category) {
                return (
                  <li
                    key={idx}
                    className="font-mono text-destructive"
                  >
                    ✗ {finding.vendor}:{' '}
                    {finding.result || 'Detected'}
                  </li>
                );
              }
              const impact = typeof finding?.scoreImpact === 'number' ? finding.scoreImpact : null;
              const prefix = impact !== null && impact >= 7 ? '✗' : '⚠';
              const impactSuffix = impact !== null ? ` (-${impact} pt${impact === 1 ? '' : 's'})` : '';
              return (
                <li
                  key={idx}
                  className={`text-sm font-medium ${prefix === '✗' ? 'text-destructive' : 'text-warning'}`}
                >
                  {prefix}{' '}
                  <span className="capitalize">
                    {finding?.category || 'rule'}
                  </span>
                  {": "}
                  {finding?.description || finding?.id || 'Rule triggered'}
                  {impactSuffix}
                </li>
              );
            })}
          </ul>
        </div>
            </motion.div>
                  );
                }
              )}
      </div>

      {/* Overall Recommendation (OUTSIDE map) */}
      <motion.div
        initial={{ opacity: 0 }}
        animate={{ opacity: 1 }}
        transition={{ delay: 0.5 }}
        className={`mt-6 p-4 rounded-lg border ${
          fullScanResponse.overallStatus === 'safe'
            ? 'border-safe/50 bg-safe/10'
            : fullScanResponse.overallStatus === 'warning'
            ? 'border-warning/50 bg-warning/10'
            : 'border-destructive/50 bg-destructive/10'
        }`}
      >
        <h4 className="font-semibold mb-2">Security Recommendation</h4>
        <p className="text-sm">
          {fullScanResponse.overallStatus === 'safe' &&
            '✓ This URL appears to be safe based on all security checks.'}
          {fullScanResponse.overallStatus === 'warning' &&
            '⚠ Exercise caution with this URL. Some security indicators are concerning.'}
          {fullScanResponse.overallStatus === 'danger' &&
            '✗ This URL has significant security concerns. Proceed with extreme caution or avoid it entirely.'}
        </p>
      </motion.div>
    </motion.div>
  )}
</AnimatePresence>

      {/* Previous Session Scans */}
      {scanHistory.length > 0 && (
        <div className="mt-8 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold uppercase tracking-wider text-muted-foreground flex items-center gap-2">
              <History className="w-4 h-4" />
              Previous Scans ({scanHistory.length})
            </h3>
            <button
              type="button"
              onClick={() => setScanHistory([])}
              className="text-xs text-muted-foreground hover:text-foreground transition-colors"
            >
              Clear history
            </button>
          </div>
          {scanHistory.map((entry) => {
            const isExpanded = Boolean(expandedHistoryIds[entry.id]);
            const verdictColor =
              entry.response.overallStatus === "safe"
                ? "text-safe bg-safe/15 border-safe/30"
                : entry.response.overallStatus === "warning"
                ? "text-warning bg-warning/15 border-warning/30"
                : "text-destructive bg-destructive/15 border-destructive/30";

            return (
              <div key={entry.id} className="glass-card p-4 border border-border/40">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                  <div className="min-w-0 flex-1">
                    <p className="text-sm font-mono break-all text-foreground">{entry.url}</p>
                    {entry.response.redirected && entry.response.finalUrl && (
                      <p className="text-xs font-mono text-primary break-all mt-0.5">
                        Final destination: {entry.response.finalUrl}
                      </p>
                    )}
                  </div>
                  <div className="flex items-center gap-3 shrink-0">
                    <span className={`text-xs font-semibold px-2.5 py-1 rounded border ${verdictColor}`}>
                      {entry.totalScore}/100 • {entry.response.overallStatus.toUpperCase()}
                    </span>
                    <button
                      type="button"
                      onClick={() => toggleHistoryItem(entry.id)}
                      className="text-xs text-muted-foreground hover:text-foreground flex items-center gap-1"
                    >
                      {isExpanded ? (
                        <>
                          Hide <ChevronUp className="w-4 h-4" />
                        </>
                      ) : (
                        <>
                          Details <ChevronDown className="w-4 h-4" />
                        </>
                      )}
                    </button>
                  </div>
                </div>

                {isExpanded && (
                  <div className="mt-4 pt-4 border-t border-border/40 grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs">
                    {Object.entries(entry.response.phases).map(([pKey, pVal]: [string, any]) => (
                      <div
                        key={pKey}
                        className="flex items-center justify-between px-3 py-2 rounded bg-background/40 border border-border/30"
                      >
                        <span className="font-medium text-foreground">{pVal.name || pKey}</span>
                        <span
                          className={`font-mono ${
                            pVal.status === "safe"
                              ? "text-safe"
                              : pVal.status === "warning"
                              ? "text-warning"
                              : pVal.status === "skipped"
                              ? "text-muted-foreground"
                              : "text-destructive"
                          }`}
                        >
                          {pVal.status === "skipped" ? "Skipped" : `${pVal.score}/${pVal.maxScore}`}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}