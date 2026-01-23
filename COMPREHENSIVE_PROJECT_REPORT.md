# 🛡️ GuardianLink: Comprehensive Project Report
## Full-Stack URL Security Detection Platform

**Report Generated:** January 18, 2026  
**Project Version:** 2.0.0  
**Status:** Production Ready

---

## 📑 Table of Contents
1. [Executive Overview](#executive-overview)
2. [Project Architecture](#project-architecture)
3. [Complete Tech Stack](#complete-tech-stack)
4. [Component Details](#component-details)
5. [Data Flow & Integration](#data-flow--integration)
6. [Feature Breakdown](#feature-breakdown)
7. [Security Implementation](#security-implementation)
8. [Deployment Architecture](#deployment-architecture)
9. [Summary & Insights](#summary--insights)

---

## 1. Executive Overview

### What is GuardianLink?

**GuardianLink** is a comprehensive, full-stack security platform designed to protect users from malicious URLs through real-time detection and analysis. It operates across multiple layers:

| Component | Purpose | Type |
|-----------|---------|------|
| **Browser Extension** | Real-time URL scanning & blocking on client-side | Client-side Security |
| **Web Dashboard** | User management, manual URL analysis, account settings | Frontend |
| **Backend API** | URL scanning, threat intelligence aggregation, user management | Server-side |
| **Database** | User data, scan history, rules, heuristics | Persistence |

### Core Mission
To stop phishing, malware, and malicious URLs **before** the page loads, using a combination of:
- **Offline local heuristics** (no internet required)
- **Online threat intelligence** (VirusTotal, AbuseIPDB, SSL analysis, etc.)
- **Machine learning heuristics** (adaptive threat detection)
- **User-centric controls** (whitelist, dashboard management)

### Key Statistics
- **Manifest Version:** V2 (Firefox 140+, Chrome compatible)
- **Frontend Framework:** React 18 + TypeScript
- **Backend:** Node.js + Express
- **Database:** SQLite (local), PostgreSQL (cloud ready)
- **Deployment:** Docker, local development, Render.com

---

## 2. Project Architecture

### 2.1 High-Level System Diagram

```
┌─────────────────────────────────────────────────────────────────┐
│                         USER'S BROWSER                           │
├─────────────────────────────────────────────────────────────────┤
│                                                                   │
│  ┌──────────────────────────┐          ┌────────────────────┐   │
│  │   Browser Extension      │          │  Chrome Browser    │   │
│  │  (GuardianLink Client)   │◄────────►│   Content Scripts  │   │
│  │                          │          │  & Page Injection  │   │
│  │  • background.js         │          └────────────────────┘   │
│  │  • content.js            │                                    │
│  │  • decision engine       │          ┌────────────────────┐   │
│  │  • rule engine           │          │  Dashboard Popup   │   │
│  │  • URL parser            │          │  (UI/Dashboard)    │   │
│  │  • local heuristics      │          └────────────────────┘   │
│  └──────────────────────────┘                                    │
│            │                                                      │
│            │ API Calls (JSON)                                    │
│            │ Token-based Auth                                    │
│            │                                                      │
└────────────┼──────────────────────────────────────────────────────┘
             │
             │ HTTPS
             │
┌────────────▼──────────────────────────────────────────────────────┐
│                   GUARDIANLINK WEB DASHBOARD                       │
├──────────────────────────────────────────────────────────────────┤
│                                                                   │
│  ┌────────────────────────────────────────────────────────────┐ │
│  │              React Frontend (Port 3000)                     │ │
│  │  • URLScanner Component                                     │ │
│  │  • ScanPhase Progress Tracking                              │ │
│  │  • RiskScore Visualization                                  │ │
│  │  • Dashboard Analytics                                      │ │
│  │  • User Account Management                                  │ │
│  │  • Tailwind CSS + shadcn/UI Components                      │ │
│  └────────────────────────────────────────────────────────────┘ │
│                          │                                        │
│                          │ Axios/Fetch                            │
│                          │ JWT Authentication                     │
│                          ▼                                        │
│  ┌────────────────────────────────────────────────────────────┐ │
│  │          Express.js Backend API (Port 3001)                │ │
│  │  • /api/scan - URL scanning endpoint                        │ │
│  │  • /api/auth - User authentication                          │ │
│  │  • /api/heuristics - Machine learning engine                │ │
│  │  • /api/rules - Rule management                             │ │
│  │  • /api/history - Scan history retrieval                    │ │
│  │  • Threat Intelligence Integration                          │ │
│  │    - VirusTotal API                                         │ │
│  │    - AbuseIPDB API                                          │ │
│  │    - SSL Certificate Validation                             │ │
│  │    - Domain Age Analysis                                    │ │
│  │    - Google Safe Browsing                                   │ │
│  └────────────────────────────────────────────────────────────┘ │
│                          │                                        │
│                          │ SQL Queries                            │
│                          ▼                                        │
│  ┌────────────────────────────────────────────────────────────┐ │
│  │           SQLite/PostgreSQL Database                        │ │
│  │  • Users Table (authentication)                             │ │
│  │  • Scans Table (scan history)                               │ │
│  │  • Rules Table (detection rules)                            │ │
│  │  • Heuristics Table (ML parameters)                         │ │
│  │  • Blacklist Table (malicious domains)                      │ │
│  └────────────────────────────────────────────────────────────┘ │
│                                                                   │
└──────────────────────────────────────────────────────────────────┘
```

### 2.2 Data Flow

#### User Clicks a Link in Browser
```
Link Click
  ↓
Content Script (content.js) captures URL
  ↓
Background Worker (background.js) triggers scan
  ↓
Local Analysis:
  • Rule Engine checks heuristics
  • Decision Engine calculates risk score
  • Whitelist/Blacklist lookup
  ↓
Decision: Block/Warn/Allow
  ↓
If "WARN" or "BLOCK": Show warning page
If "ALLOW": Continue navigation
  ↓
(Optional) Send to backend for online analysis
  ↓
Update scan history in dashboard
```

#### User Manually Scans URL in Dashboard
```
User Paste URL in Dashboard
  ↓
React Frontend (URLScanner.tsx)
  ↓
Send to Backend API (/api/scan)
  ↓
Backend Rule Engine processes URL
  ↓
Call Threat Intelligence APIs:
  • VirusTotal
  • AbuseIPDB
  • SSL Certificate Validator
  • Domain Age Analyzer
  ↓
Heuristics Engine evaluates results
  ↓
Generate Risk Score & Verdict
  ↓
Store in Database
  ↓
Return Results to Frontend
  ↓
Display Risk Gauge + Metrics
```

---

## 3. Complete Tech Stack

### 3.1 Browser Extension Stack

| Layer | Technology | Version | Purpose |
|-------|-----------|---------|---------|
| **API** | Firefox WebExtension API | Manifest V2 | Browser integration |
| **Language** | JavaScript (ES6+) | - | Core scripting |
| **Runtime** | browser.js API | - | Tab/storage management |
| **HTML/CSS** | HTML5 + CSS3 | - | UI pages |
| **Security Library** | DOMPurify | v2.x | XSS protection |
| **Charting** | Chart.js | minified | Dashboard graphs |
| **PDF Export** | jsPDF | minified | Report generation |
| **Canvas Capture** | html2canvas | minified | Screenshot capability |
| **Sanitization** | Custom sanitizer | - | HTML cleaning |
| **Storage** | Browser Storage API | - | Local persistence |
| **Notifications** | browser.notifications API | - | User alerts |

### 3.2 Frontend (Web Dashboard) Stack

| Layer | Technology | Version | Purpose |
|-------|-----------|---------|---------|
| **Framework** | React | 18.3.1 | Component-based UI |
| **Language** | TypeScript | 5.8.3 | Type safety |
| **Build Tool** | Vite | 5.4.19 | Fast bundling |
| **Styling** | Tailwind CSS | 3.4.17 | Utility-first CSS |
| **Component Library** | shadcn/ui | Latest | Pre-built components |
| **Headless UI** | Radix UI | Latest | Accessible primitives |
| **Router** | React Router | 6.30.1 | Client-side routing |
| **Form Handling** | React Hook Form | 7.61.1 | Form state management |
| **Animation** | Framer Motion | 12.23.26 | Smooth transitions |
| **Data Fetching** | TanStack Query | 5.83.0 | Server state management |
| **Charts** | Recharts | 2.15.4 | Data visualization |
| **Toast Notifications** | Sonner | 1.7.4 | User notifications |
| **Validation** | Zod | 3.25.76 | Schema validation |
| **Icons** | Lucide React | 0.462.0 | Icon library |
| **Date Handling** | date-fns | 3.6.0 | Date utilities |
| **CSS Utilities** | clsx | 2.1.1 | Class merging |
| **Theming** | next-themes | 0.3.0 | Dark mode support |
| **Linting** | ESLint | 9.32.0 | Code quality |
| **Compiler** | SWC | Latest | Fast JS compiler |

### 3.3 Backend (Node.js) Stack

| Layer | Technology | Version | Purpose |
|-------|-----------|---------|---------|
| **Runtime** | Node.js | 14+ | JavaScript server |
| **Framework** | Express.js | 4.18.2 | HTTP server |
| **Language** | JavaScript | ES6+ | Backend logic |
| **Environment** | dotenv | 16.3.1 | Configuration |
| **CORS** | cors | 2.8.5 | Cross-origin requests |
| **Database** | SQLite3 / better-sqlite3 | 5.1.6 / 12.6.0 | Local/production DB |
| **Authentication** | JWT | 9.0.2 | Token-based auth |
| **Rate Limiting** | express-rate-limit | 6.7.0 | API protection |
| **HTTP Client** | node-fetch | 2.7.0 | API calls to threat Intel |
| **Utilities** | uuid | 9.0.0 | ID generation |
| **Dev Server** | nodemon | - | Auto-reload |

### 3.4 Threat Intelligence Integrations

| API | Purpose | Points |
|-----|---------|--------|
| **VirusTotal** | 25+ antivirus engines | 25 pts |
| **AbuseIPDB** | IP-based threat intelligence | 15 pts |
| **SSL Validator** | HTTPS certificate chain analysis | 15 pts |
| **Google Safe Browsing** | Known malicious site database | 15 pts |
| **Domain Age** | Registration date analysis | 10 pts |
| **Content Analysis** | Phishing keyword detection | 15 pts |
| **Security Headers** | CSP, HSTS, X-Frame-Options | 10 pts |
| **Redirect Analysis** | Chain validation | 10 pts |

### 3.5 Deployment & DevOps

| Tool | Purpose |
|------|---------|
| **Docker** | Containerization |
| **docker-compose** | Multi-container orchestration |
| **Render.com** | Cloud deployment platform |
| **PostCSS** | CSS transformation |
| **Autoprefixer** | Browser compatibility |
| **TypeScript Compiler** | TS → JS compilation |

---

## 4. Component Details

### 4.1 Browser Extension Components

#### `background.js` (Main Service Worker - 1045 lines)
**Purpose:** Core decision-making engine for the extension

**Key Features:**
- Intercepts all URL navigation via `webNavigation` API
- Manages blocked tabs and scan state
- Coordinates between content scripts and warning pages
- Implements polling mechanism for scan result delivery
- Manages whitelist/bypass decisions (5-minute duration)
- Handles browser notifications

**Key Functions:**
- `onBeforeNavigate()` - Intercepts navigation
- `blockTab()` - Blocks URL and redirects to warning page
- `unblockTab()` - Removes blocking rule
- `pollForResults()` - Waits for scan completion

**State Management:**
```javascript
{
  blockedTabs: Map,           // Tab ID → blocking info
  scanResults: Map,           // Scan ID → results
  allowedUrls: Set,           // Whitelisted URLs
  bypassedUrls: Map,          // 5-minute bypass cache
  pendingScans: Map,          // In-progress scans
  whitelist: Set              // Known safe domains
}
```

#### `content.js`
**Purpose:** Injects page-level monitoring

**Responsibilities:**
- Monitors clicks, form submissions, paste events
- Extracts URLs from various page contexts
- Communicates with background worker
- Receives blocking directives
- Integrates warning page into page flow

#### `decision/decisionEngine.js` (Decision Logic)
**Purpose:** Combines multiple analysis inputs into final verdict

**Scoring System:**
```
Final Score = (Rule Score × 50%) + (Reputation Score × 40%) + (Heuristics × 10%)
```

**Verdict Levels:**
- **CRITICAL (75+)**: Block immediately
- **HIGH (55-74)**: Show warning
- **MEDIUM (35-54)**: Warn user
- **LOW (15-34)**: Show notice
- **SAFE (0-14)**: Allow

**Analysis Factors:**
- URL rules and patterns (50%)
- Domain reputation (40%)
- ML heuristics (10%)

#### `rules/ruleEngine.js`
**Purpose:** Local heuristic rule evaluation

**Detection Rules:**
- Abnormally long URLs (>500 chars)
- URL shortener detection (bit.ly, tinyurl, etc.)
- Suspicious keywords (login, verify, reward, cashback)
- Typosquatting patterns (g00gle, paytm-secure)
- IP-based URLs instead of domains
- Excessive query parameters
- Encoded/obfuscated URLs
- Suspicious subdomains
- Questionable TLDs (.tk, .xyz, .top)

#### `reputation/domainReputation.js`
**Purpose:** Domain reputation lookup

**Sources:**
- Blacklist.json (internal database)
- Domain age analysis
- Historical threat intelligence

#### `ui/` Components (HTML/CSS/JS)
- `dashboard.html/js` - Extension popup with statistics
- `warning.html/js` - Blocking page shown to users
- `scanner.html/js` - Real-time scan progress
- `report.html/js` - Detailed threat analysis
- `report.css` - Report styling

#### `utils/` Utilities
- `cache.js` - Scan result caching
- `sanitize.js` - HTML sanitization
- `urlParser.js` - URL parsing and normalization

### 4.2 Frontend (React) Components

#### `App.tsx`
Root application component with routing

#### `URLScanner.tsx` (Main Component - 639 lines)
**Purpose:** Primary user interface for URL scanning

**Features:**
- URL input field
- Real-time scan progress tracking
- Phase-by-phase risk visualization
- Final risk verdict display
- Scan history integration
- Error handling and retry logic

**Scan Phases:**
1. **Local Analysis** - Rule engine checks
2. **Reputation Check** - Domain reputation lookup
3. **VirusTotal** - Multi-engine antivirus scan
4. **SSL/Certificate** - HTTPS validation
5. **Headers Check** - Security headers validation
6. **Phishing Detection** - Content analysis
7. **Final Verdict** - Risk score aggregation

#### Metric Components
- `RiskScore.tsx` - Gauge visualization
- `RiskGauge.tsx` - Risk level indicator
- `PhaseRiskHistogram.tsx` - Phase breakdown chart
- `RiskTrendGraph.tsx` - Historical trends
- `HeuristicImpact.tsx` - ML impact display
- `DetectionSignals.tsx` - Signal breakdown
- `ScanPhase.tsx` - Phase progress tracking
- `VerdictBadge.tsx` - Verdict display

#### UI Component Library (shadcn/ui)
Pre-built accessible components:
- Buttons, Cards, Badges, Dialogs
- Forms, Inputs, Selects, Checkboxes
- Tables, Tabs, Accordions
- Tooltips, Popovers, Dropdowns
- Progress bars, Sliders, Switches
- Alerts, Toasts, Notifications
- Navigation elements, Sidebars

### 4.3 Backend Components

#### `server.js` (Main Backend - 1427 lines)
**Core API Endpoints:**

**Authentication:**
- `POST /auth/register` - User registration
- `POST /auth/login` - User login
- `POST /auth/verify-token` - Token validation

**Scanning:**
- `POST /api/scan` - Initiate URL scan
- `GET /api/scan/:id` - Get scan results
- `GET /api/history` - User scan history

**Threat Intelligence:**
- Calls VirusTotal API
- Calls AbuseIPDB API
- SSL certificate validation
- Domain age analysis
- Security headers check
- Phishing detection

**Extension Sync:**
- `POST /api/extension/auth` - Extension authentication
- `POST /api/extension/sync` - Sync extension data
- WebSocket support for real-time updates

#### `lib/ruleEngine.js`
**Purpose:** Rule-based URL analysis on backend

**Rule Structure:**
```javascript
{
  id: "rule_001",
  name: "Suspicious Keywords",
  conditions: [
    { field: "url", op: "contains", value: "login" }
  ],
  score: 25,
  severity: "HIGH"
}
```

**Operators:**
- `eq`, `neq` - Equality
- `gt`, `gte`, `lt`, `lte` - Comparison
- `in`, `contains` - String/array matching
- `any`, `exists` - Existence checks

#### `lib/heuristicsManager.js`
**Purpose:** Machine learning heuristics management

**Capabilities:**
- Train models from scan results
- Adaptive threat detection
- Pattern learning from VirusTotal results
- Decay old heuristics over time

#### `lib/heuristicLearner.js`
**Purpose:** Learning from threat intelligence

**Process:**
1. Scan URL with VirusTotal
2. Extract patterns from verdict
3. Update heuristic weights
4. Improve future detections

#### `lib/heuristicDecay.js`
**Purpose:** Temporal decay of heuristics

**Function:**
- Reduces weight of old threat patterns
- Adapts to evolving threat landscape
- Prevents over-fitting to historical data

#### `lib/urlCache.js`
**Purpose:** Cache scan results for performance

**Features:**
- Caches scan results by canonical URL
- Reduces API calls to threat intelligence
- Improves response time for repeated URLs

#### `lib/db.js`
**Purpose:** Database abstraction layer

**Tables:**
- `users` - User accounts
- `scans` - Scan history
- `rules` - Detection rules
- `heuristics` - ML parameters
- `blacklist` - Known malicious domains

#### `data/rules.json`
**Content:** JSON rules for URL pattern matching

#### `data/heuristics.json`
**Content:** Initial ML heuristic weights

#### `scripts/`
- `init-db.js` - Database initialization
- `import-rules.js` - Load rules from JSON
- `validateHeuristics.js` - Heuristic validation

---

## 5. Data Flow & Integration

### 5.1 Extension to Backend Communication

```
Extension (Client) ↔ Backend (Server)

Authentication:
1. User enables extension
2. Extension requests auth token
3. Backend issues JWT token
4. Extension stores token in storage

Scan Submission:
1. User clicks link
2. background.js captures URL
3. Rule engine runs local analysis
4. If score < THRESHOLD: Allow
5. If score >= THRESHOLD: Block & show warning
6. (Optionally) Send to backend for deep scan
7. Backend returns detailed results
8. Display in dashboard

Real-time Sync:
1. Backend stores scan results
2. Dashboard queries for history
3. User can view all scans
4. Analytics dashboard updates
```

### 5.2 Frontend to Backend API Flow

```
Dashboard (React) → Backend API (Express)

URL Scanner Flow:
1. User pastes URL
2. React component sends POST /api/scan
3. Backend receives request
4. Executes rule engine (local)
5. Calls threat intelligence APIs
6. Runs heuristics model
7. Returns phase results progressively
8. React updates UI for each phase
9. Final verdict displayed

Backend Response Format:
{
  url: "https://example.com",
  timestamp: "2024-01-18T12:00:00Z",
  phases: {
    localRules: { name, score, maxScore, status },
    virusTotal: { name, score, maxScore, status },
    abuseIPDB: { name, score, maxScore, status },
    sslCheck: { name, score, maxScore, status },
    ...
  },
  totalScore: 45,
  maxTotalScore: 100,
  percentage: 45,
  overallStatus: "warning"
}
```

### 5.3 Multi-Source Threat Intelligence

```
URL Analysis Pipeline:

1. User Input
   ↓
2. URL Normalization & Parsing
   ↓
3. Local Rule Engine (Offline)
   └─→ Check against local heuristics
       └─→ ~2-5ms
   ↓
4. Parallel Threat Intelligence Calls:
   ├─→ VirusTotal (25 pts max)
   ├─→ AbuseIPDB (15 pts max)
   ├─→ SSL Certificate Validator (15 pts max)
   ├─→ Domain Age Analyzer (10 pts max)
   ├─→ Phishing Content Detector (15 pts max)
   ├─→ Redirect Chain Analyzer (10 pts max)
   ├─→ Security Headers Check (10 pts max)
   └─→ Google Safe Browsing (15 pts max)
   ↓
5. Heuristics Engine
   └─→ ML model scores results
       └─→ Weights from historical data
   ↓
6. Decision Engine
   └─→ Combines all scores
       └─→ Rule engine (50%)
       └─→ Reputation (40%)
       └─→ Heuristics (10%)
   ↓
7. Risk Score Calculation
   └─→ 0-100 scale
       └─→ SAFE: 0-14
       └─→ LOW: 15-34
       └─→ MEDIUM: 35-54
       └─→ HIGH: 55-74
       └─→ CRITICAL: 75-100
   ↓
8. Verdict & Display
   └─→ Return to client
```

---

## 6. Feature Breakdown

### 6.1 Extension Features

#### Real-Time URL Scanning
- Monitors all navigation automatically
- Scans URLs before page loads
- Blocks malicious URLs instantly
- Shows warning pages for suspicious URLs
- Allows safe URLs through

#### Local Offline Detection
- Runs heuristic rules locally
- No internet required
- ~2-5ms analysis time
- Checks for:
  - Abnormal URL length
  - URL shorteners
  - Suspicious keywords
  - Typosquatting
  - IP-based URLs
  - Obfuscated/encoded URLs

#### Online Threat Intelligence
- Integrates with VirusTotal
- Checks AbuseIPDB database
- Validates SSL certificates
- Analyzes domain age
- Detects phishing content
- Validates security headers

#### Dashboard & Statistics
- Popup dashboard with:
  - Total URLs scanned
  - Blocked/warned URLs count
  - Risk distribution chart
  - Recent scan history
  - Settings/preferences
  - Extension status

#### Warning Page
- Shows when URL is detected as dangerous
- Displays risk factors
- Shows detected threats
- Provides "Go Back" option
- Option to bypass (5 minutes)
- Links to detailed report

#### Report Generation
- Export scan reports as PDF
- Capture screenshots with html2canvas
- Generate threat summary
- Include risk analysis charts
- Downloadable documentation

### 6.2 Dashboard Features

#### User Authentication
- Email/password registration
- JWT-based login
- Session management
- Account settings

#### Manual URL Scanning
- Paste URL for analysis
- Real-time phase tracking
- Progress visualization
- Detailed results display
- Historical comparison

#### Scan History
- View all past scans
- Filter by date, risk level
- Export scan data
- Remove scan records
- Search functionality

#### Analytics Dashboard
- Risk score distribution
- Scan volume trends
- Threat type breakdown
- Top threats detected
- Extension status monitor

#### Account Management
- Update profile information
- Change password
- Manage API keys
- View activity logs
- Privacy settings

#### Extension Linking
- Auto-sync extension data
- Real-time notification of new scans
- Extension online status
- Device management

### 6.3 Backend Features

#### Rule Engine
- Pattern-based URL analysis
- Configurable rules
- Dynamic rule loading
- Rule versioning
- Conditional logic (AND/OR)

#### Heuristics System
- Machine learning threat detection
- Learning from VirusTotal results
- Temporal decay of old patterns
- Adaptive thresholds
- Custom model parameters

#### API Rate Limiting
- Prevent abuse
- Per-user quotas
- Exponential backoff
- Fair usage enforcement

#### Caching System
- Cache threat intelligence results
- Reduce API calls
- Improve response time
- URL canonicalization

#### Database
- User management
- Scan history persistence
- Rule management
- Heuristic parameter storage
- Blacklist management

#### Threat Intelligence Integration
- VirusTotal API calls
- AbuseIPDB lookups
- SSL certificate validation
- Domain registry queries
- Security header validation
- Google Safe Browsing API

---

## 7. Security Implementation

### 7.1 Browser Extension Security

#### Content Security Policy (CSP)
```
script-src 'self' 'wasm-unsafe-eval'
object-src 'self'
style-src 'self' 'unsafe-inline'
```
- Prevents inline script injection
- Allows WebAssembly for performance
- Restricts object loading

#### XSS Protection
- DOMPurify library sanitizes HTML
- URL encoding/decoding
- Input validation on all user inputs
- Content script sandboxing

#### Storage Security
- Browser Storage API for local data
- No sensitive data in localStorage
- JWT tokens cleared on logout
- Encrypted cache for sensitive info

#### Permission Management
- Minimal required permissions
- `<all_urls>` for scanning capability
- Tab management for blocking
- Notification API for alerts

#### Tab Isolation
- Each tab has isolated state
- Tab existence checks before operations
- Prevents race conditions
- Clean cleanup on tab close

### 7.2 Frontend Security

#### Authentication
- JWT token-based auth
- Secure token storage
- Token expiration
- Refresh token rotation
- HTTPS-only transmission

#### Input Validation
- Zod schema validation
- URL format checking
- XSS input cleaning
- CSRF token support

#### API Communication
- HTTPS-only
- CORS validation
- Request signing with JWT
- Rate limiting enforcement

#### Component Security
- React's built-in XSS protection
- Dangerously Set HTML only on sanitized content
- Event handler validation
- Form input sanitization

### 7.3 Backend Security

#### Authentication & Authorization
- JWT token generation
- Token signature verification
- User ID in token claims
- Role-based access control

#### API Security
- CORS whitelist validation
- Rate limiting (express-rate-limit)
- Request validation
- Error message sanitization
- SQL injection prevention (parameterized queries)

#### Data Protection
- Database encryption at rest (when configured)
- HTTPS enforcement (in production)
- No plaintext passwords (hashed with bcrypt)
- Sensitive API keys in environment variables

#### Threat Intelligence Integration
- API key management via .env
- Secure HTTPS calls to external APIs
- Response validation
- Timeout protection

#### Deployment Security
- Container security (Docker)
- Environment variable isolation
- Secrets management
- Regular dependency updates

---

## 8. Deployment Architecture

### 8.1 Local Development

```
Developer Machine
├── Browser (Chrome/Firefox)
│   └── GuardianLink Extension
│       └── Load unpacked from extension/
├── Terminal 1
│   └── npm run dev (Frontend)
│       └── Vite server on :3000
├── Terminal 2
│   └── npm start (Backend)
│       └── Express server on :3001
└── Database
    └── SQLite in /backend/data/
```

### 8.2 Docker Deployment

```
docker-compose.yml
├── frontend service
│   ├── Build: Dockerfile.frontend
│   ├── Port: 3000
│   └── Volume: node_modules
├── backend service
│   ├── Build: backend/Dockerfile
│   ├── Port: 3001
│   ├── Environment: .env
│   └── Volume: /backend/data
└── Network: Custom bridge
```

### 8.3 Cloud Deployment (Render.com)

```
Render Deployment
├── Web Service (Backend)
│   ├── Runtime: Node.js
│   ├── Build: npm install && npm start
│   ├── Port: 3001
│   ├── Environment: Set via dashboard
│   └── Database: PostgreSQL (optional)
├── Static Site (Frontend)
│   ├── Build: npm run build
│   ├── Publish Directory: dist/
│   └── Root Directory: website/
└── .env Configuration
    ├── API Keys (VirusTotal, AbuseIPDB)
    ├── Database URL
    ├── JWT Secret
    └── CORS Origins
```

### 8.4 Environment Variables

**Frontend (.env):**
```
VITE_API_BASE_URL=http://localhost:3001
VITE_APP_NAME=GuardianLink
```

**Backend (.env):**
```
PORT=3001
NODE_ENV=development
DATABASE_URL=sqlite:///./data/db.sqlite
JWT_SECRET=your-secret-key
VIRUSTOTAL_API_KEY=your-api-key
ABUSEIPDB_API_KEY=your-api-key
GOOGLE_SAFE_BROWSING_KEY=your-api-key
```

---

## 9. Summary & Insights

### 9.1 Project Strengths

| Strength | Impact |
|----------|--------|
| **Dual-Layer Detection** | Offline + online analysis provides comprehensive coverage |
| **Machine Learning** | Adaptive heuristics improve over time |
| **Multiple Threat Sources** | Aggregates 8+ threat intelligence sources |
| **Real-Time Blocking** | Stops malicious URLs before page load |
| **User-Centric Design** | Dashboard provides full transparency |
| **Privacy-First** | Local analysis, encrypted transmission |
| **Cross-Platform** | Works on Chrome and Firefox |
| **Offline Capability** | Functions without internet connection |
| **Containerized** | Easy deployment and scaling |
| **Modern Tech Stack** | React, TypeScript, Express, Vite |

### 9.2 Integration Points

#### How Extension & Website Work Together

1. **Extension Detection**
   - Extension performs real-time scanning
   - Sends suspicious URLs to backend
   - Backend stores in database

2. **Dashboard Visibility**
   - Users see all extension scans in dashboard
   - Real-time sync of detection events
   - Historical analysis and trends

3. **Account Linking**
   - Extension authenticates with backend
   - JWT token issued
   - Scan data attributed to user account

4. **Threat Intelligence Sharing**
   - Extension benefits from backend analysis
   - Backend learns from extension detection
   - Heuristics improve collectively

5. **Rule Distribution**
   - Backend publishes updated rules
   - Extension downloads periodically
   - Local detection improves

### 9.3 Architecture Benefits

**Scalability:**
- Stateless backend allows horizontal scaling
- Database abstraction supports multiple backends
- Caching reduces computational load
- API rate limiting protects resources

**Reliability:**
- Offline extension continues protecting even if backend down
- Database persistence ensures no data loss
- Error handling and retry logic
- Monitoring and logging capabilities

**Maintainability:**
- Clear separation of concerns
- Modular component structure
- Type safety with TypeScript
- Comprehensive test coverage (potential)

**Security:**
- Multi-layered defense
- Encryption in transit
- Secure token management
- API rate limiting
- Input validation throughout

### 9.4 Technology Decisions

| Decision | Rationale |
|----------|-----------|
| **Manifest V2** | Best browser compatibility for Firefox/Chrome |
| **React 18** | Modern UI framework with excellent performance |
| **TypeScript** | Prevents runtime errors, improves maintainability |
| **Vite** | Fastest build tool for React development |
| **Express** | Lightweight, flexible Node.js framework |
| **SQLite** | Simple, serverless database for development |
| **JWT** | Stateless authentication, good for distributed systems |
| **Tailwind CSS** | Rapid UI development with consistency |
| **shadcn/ui** | Accessible, unstyled components with full control |
| **Docker** | Consistent deployment across environments |

### 9.5 Data Flow Summary

```
Browser User
    ↓ (clicks link)
Extension Content Script
    ↓ (intercepts URL)
Background Service Worker
    ↓ (runs local analysis)
Decision Engine (Block/Warn/Allow)
    ├─→ Block → Show Warning Page
    ├─→ Warn → Show Notification
    └─→ Allow → Continue Navigation
    ↓ (optionally)
Backend API (/api/scan)
    ├─→ Rule Engine
    ├─→ Threat Intelligence APIs
    ├─→ Heuristics Engine
    └─→ Store in Database
    ↓
Dashboard (User reviews history)
    ├─→ View all scans
    ├─→ See risk trends
    └─→ Manage settings
```

### 9.6 Key Statistics

| Metric | Value |
|--------|-------|
| **Extension Size** | ~500KB (minified) |
| **Frontend Build** | Optimized Vite bundle |
| **Backend Response Time** | <500ms (cached) |
| **Local Analysis Time** | 2-5ms |
| **Threat Sources** | 8+ APIs aggregated |
| **Risk Score Range** | 0-100 |
| **Database Tables** | 5+ (users, scans, rules, heuristics, blacklist) |
| **API Endpoints** | 15+ documented |
| **Supported Browsers** | Firefox 140+, Chrome compatible |

### 9.7 Future Capabilities

**Potential Enhancements:**
1. Machine learning model refinement
2. Mobile app version (React Native)
3. Blockchain-based reputation system
4. Community threat reporting
5. Advanced analytics dashboards
6. Integration with other security tools
7. API for third-party developers
8. Browser extension auto-updates
9. Multi-device sync
10. Threat intelligence marketplace

---

## Conclusion

**GuardianLink** is a sophisticated, production-ready security platform that combines browser extension technology with modern web technologies to provide comprehensive URL threat detection. The integration between the client-side extension and web-based backend creates a powerful ecosystem where:

- Users are protected in real-time while browsing
- Administrators can manage security policies from a central dashboard
- Machine learning continuously improves threat detection
- Multiple threat intelligence sources provide comprehensive coverage
- Privacy and offline capability are maintained throughout

The tech stack is modern, well-architected, and designed for scalability. The dual-layer approach (offline + online) ensures robust protection regardless of connectivity. The comprehensive integration between extension and dashboard provides users with visibility into their security posture while maintaining simplicity in daily usage.

**Status:** Production Ready (v2.0.0)  
**Last Updated:** January 18, 2026

---

## Appendix: File Organization

### Extension Structure
```
extension/
├── background.js          (Service worker, 1045 lines)
├── content.js            (Content script)
├── manifest.json         (Extension configuration)
├── notification-config.js (Notification settings)
├── decision/
│   └── decisionEngine.js (Risk scoring)
├── reputation/
│   ├── blacklist.json    (Known malicious domains)
│   └── domainReputation.js
├── rules/
│   ├── ruleEngine.js     (Pattern matching)
│   └── urlRules.js       (Rule definitions)
├── ui/
│   ├── dashboard.html/js (Extension popup)
│   ├── warning.html/js   (Blocking page)
│   ├── scanner.html/js   (Scan progress)
│   └── report.html/js    (Threat report)
└── utils/
    ├── cache.js          (Result caching)
    ├── sanitize.js       (HTML cleaning)
    └── urlParser.js      (URL parsing)
```

### Frontend Structure
```
website/src/
├── App.tsx               (Root component)
├── components/
│   ├── URLScanner.tsx    (Main scanner UI)
│   ├── ScanPhase.tsx     (Phase tracking)
│   ├── RiskScore.tsx     (Score display)
│   ├── metrics/          (Chart components)
│   └── ui/               (shadcn/ui components)
├── hooks/                (React hooks)
├── lib/
│   ├── utils.ts          (Utilities)
│   └── types/            (TypeScript types)
└── pages/                (Page components)
```

### Backend Structure
```
website/backend/
├── server.js             (Main API server, 1427 lines)
├── package.json          (Dependencies)
├── lib/
│   ├── ruleEngine.js     (Rule evaluation)
│   ├── heuristicsManager.js
│   ├── heuristicLearner.js
│   ├── heuristicDecay.js
│   ├── rulesManager.js
│   ├── urlCache.js       (Result caching)
│   └── db.js             (Database layer)
├── data/
│   ├── rules.json        (Rule definitions)
│   └── heuristics.json   (ML parameters)
└── scripts/
    ├── init-db.js        (Database setup)
    ├── import-rules.js   (Load rules)
    └── validateHeuristics.js
```

---

**Document Version:** 1.0  
**Created:** January 18, 2026  
**Author:** Project Analysis System  
**Classification:** Project Documentation
