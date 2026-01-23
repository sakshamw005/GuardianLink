# 🔔 Firefox Notification Testing Guide

## Quick Test Instructions

### Step 1: Reload Extension
1. Go to `about:debugging#/runtime/this-firefox`
2. Find "GuardianLink - URL Security Shield"
3. Click **"Reload"** button

### Step 2: Grant Notification Permission
1. Go to `about:preferences#privacy`
2. Scroll to "Permissions" section
3. Find "Notifications"
4. Find "GuardianLink" in the list
5. Change from "Block" → **"Allow"**

### Step 3: Test Notifications

#### Option A: Using Browser Console (Recommended)
1. Press **F12** to open Developer Tools
2. Go to **Console** tab
3. Run these commands:

```javascript
// Test BLOCK notification (red, requires click)
testNotification('BLOCK')

// Test WARN notification (orange, auto-closes)
testNotification('WARN')

// Test ALLOW notification (green, auto-closes)
testNotification('ALLOW')

// Or use default (ALLOW)
testNotification()
```

**Expected Output:**
```
🧪 Testing notification for verdict: BLOCK
📢 Creating notification for BLOCK: example.com
✅ Notification created successfully with ID: notification-id-xxx
   Verdict: BLOCK | Domain: example.com | Score: 10%
```

#### Option B: Navigate to a Real Website
1. Visit any website (e.g., google.com)
2. Wait for scan to complete
3. Watch for notification popup in top-right corner
4. Check browser console for notification logs

### Step 4: Verify Notification Appears

Look for a popup in the **top-right corner** of Firefox:

**BLOCK Notification (Red):**
```
┌─────────────────────────────────────┐
│ 🛑 Malicious URL Blocked            │
├─────────────────────────────────────┤
│ Domain: example.com                 │
│ Risk Score: 90% (Critical)          │
│ Time: 2:45 PM                       │
│ Action: URL has been blocked...     │
│ [Requires user click to dismiss]    │
└─────────────────────────────────────┘
```

**WARN Notification (Orange):**
```
┌─────────────────────────────────────┐
│ ⚠️ Suspicious Website Detected      │
├─────────────────────────────────────┤
│ Domain: example.com                 │
│ Risk Score: 50% (Medium)            │
│ Time: 2:46 PM                       │
│ Action: Review warning...           │
│ [Auto-closes after timeout]         │
└─────────────────────────────────────┘
```

**ALLOW Notification (Green):**
```
┌─────────────────────────────────────┐
│ ✅ Website Safe                     │
├─────────────────────────────────────┤
│ Domain: google.com                  │
│ Safety Score: 90%                   │
│ Time: 2:47 PM                       │
│ Status: Safe to visit.              │
│ [Auto-closes after timeout]         │
└─────────────────────────────────────┘
```

## Console Output Reference

### Successful Notification Creation
```
📢 Creating notification for BLOCK: evil.com
✅ Notification created successfully with ID: guardianlink-block-1704984300000
   Verdict: BLOCK | Domain: evil.com | Score: 10%
```

### Error in Notification Creation
```
❌ Failed to show notification: NotificationsError: Permission denied
   Error details: Error: NotificationsError
```

**Solution**: Grant notification permission in Firefox Settings

## How the Notification API Works

```javascript
// Proper browser.notifications.create() syntax:
await browser.notifications.create({
  type: "basic",                          // Always "basic" for simple notifications
  iconUrl: browser.runtime.getURL(...),   // Path to icon image
  title: "Notification Title",            // Main heading
  message: "Message content",             // Detailed message
  requireInteraction: true,               // true = user must click to dismiss
  tag: "unique-id"                        // Used to replace previous notification
});
```

## Parameters Explanation

| Parameter | Type | Values | Purpose |
|-----------|------|--------|---------|
| `type` | string | "basic" | Notification type (we only use basic) |
| `title` | string | Any text | Main heading of notification |
| `message` | string | Any text | Detailed message (supports \n for newlines) |
| `iconUrl` | string | Path to image | Icon displayed in notification |
| `requireInteraction` | boolean | true/false | true = user clicks to dismiss, false = auto-closes |
| `tag` | string | Unique ID | Replaces previous notification with same tag |

## Implementation in GuardianLink

The `showScanNotification()` function:
1. Extracts domain from URL
2. Calculates risk score (100 - safety score)
3. Formats notification message with domain, score, timestamp
4. Calls `browser.notifications.create()` with proper parameters
5. Logs success/failure to console

The `testNotification()` function:
1. Takes verdict as parameter (BLOCK, WARN, or ALLOW)
2. Creates test URL and score
3. Calls `showScanNotification()` to create notification
4. Used for testing without actual URL scans

## Firefox Notification Settings

**Required Permissions:**
- ✅ "notifications" in manifest.json (already included)
- ✅ User grants permission in Firefox Settings

**Browser Settings Path:**
`about:preferences#privacy` → Scroll to "Notifications" → Allow "GuardianLink"

**Browser Console Settings:**
View all notification permissions:
```javascript
// In Firefox Browser Console (Ctrl+Shift+J in normal window):
Services.prefs.getCharPref('permissions.default.desktop-notification')
```

## Troubleshooting

### Notification Not Appearing
1. Check Firefox notification permission: `about:preferences#privacy`
2. Verify GuardianLink is in the allowed list
3. Check browser console for error messages
4. Reload extension in `about:debugging`

### Permission Denied Error
1. Go to Firefox Settings
2. Privacy & Security → Permissions → Notifications
3. Change GuardianLink from "Block" to "Allow"

### Can't Find Icon File
1. Verify `assets/icon-128.png` exists in extension folder
2. Check file path in manifest.json
3. Icon should be 128x128 pixels minimum

### Console Not Showing Logs
1. Make sure you're in the **right console**:
   - Browser Console: `Ctrl+Shift+J` (for background worker)
   - Page Console: `F12` (for web page)
2. Extension logs appear in **Browser Console**

## Testing Checklist

- [ ] Reloaded extension in about:debugging
- [ ] Granted notification permission in Firefox
- [ ] Opened browser console (Ctrl+Shift+J)
- [ ] Ran `testNotification('BLOCK')`
- [ ] Saw notification popup appear
- [ ] Saw console logs with ✅ success message
- [ ] Tested all three verdicts (BLOCK, WARN, ALLOW)
- [ ] Clicked BLOCK notification to dismiss
- [ ] Watched WARN/ALLOW auto-close

## Quick Debugging Commands

```javascript
// Check if notifications API is available
console.log(browser.notifications ? '✅ Available' : '❌ Not available')

// List all notification functions
console.log(Object.keys(browser.notifications))

// Run all three test notifications
testNotification('BLOCK')
testNotification('WARN')  
testNotification('ALLOW')

// Check manifest for notifications permission
console.log('Check manifest.json for "notifications" in permissions array')
```

---

**Notifications are working if you see the popup AND the ✅ success message in console!**
