
const express = require("express");
const crypto = require("crypto");

const { initializeApp, cert } = require("firebase-admin/app");
const { getAuth } = require("firebase-admin/auth");
const { getDatabase } = require("firebase-admin/database");
const { getMessaging } = require("firebase-admin/messaging");

const app = express();
app.use(express.json({ limit: "64kb" }));

const PORT = process.env.PORT || 10000;
const QR_LIFETIME_MS = 15 * 60 * 1000; // 15 minutes expiration window

const databaseUrl = process.env.FIREBASE_DATABASE_URL;
const serviceAccountJson = process.env.FIREBASE_SERVICE_ACCOUNT_JSON;

if (!databaseUrl || !serviceAccountJson) {
  throw new Error(
    "Missing FIREBASE_DATABASE_URL or FIREBASE_SERVICE_ACCOUNT_JSON"
  );
}

let serviceAccount;

try {
  serviceAccount = JSON.parse(serviceAccountJson);
} catch {
  throw new Error("FIREBASE_SERVICE_ACCOUNT_JSON is not valid JSON");
}

initializeApp({
  credential: cert(serviceAccount),
  databaseURL: databaseUrl,
});

const db = getDatabase();
const auth = getAuth();

function makeError(status, message) {
  const error = new Error(message);
  error.status = status;
  return error;
}

function hashToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

function normalizeRole(value) {
  const s = String(value || "").trim().toLowerCase();
  if (s === "parent") return "Parent";
  if (s === "child") return "Child";
  return null;
}

async function requireRole(req, res, next) {
  try {
    const header = req.headers.authorization || "";
    const match = header.match(/^Bearer (.+)$/i);

    if (!match) {
      throw makeError(401, "Missing Firebase ID token");
    }

    const decoded = await auth.verifyIdToken(match[1]);

    req.uid = decoded.uid;
    req.role = normalizeRole(decoded.role);

    if (!req.role) {
      // Fallback: If custom claim is not in the token, fetch role from Realtime Database profile
      const userSnap = await db.ref(`users/${req.uid}`).get();
      const profile = userSnap.val();
      const dbRole = normalizeRole(
        profile?.role || profile?.userRole || profile?.accountType
      );
      if (dbRole) {
        req.role = dbRole;
        // Asynchronously set custom user claim so future ID tokens include it
        auth.setCustomUserClaims(req.uid, { role: dbRole }).catch(() => {});
      }
    }

    if (!req.role) {
      throw makeError(403, "Your account does not have a valid role");
    }

    next();
  } catch (error) {
    res.status(error.status || 401).json({
      error: error.status ? error.message : "Authentication failed",
    });
  }
}

async function checkProfile(uid, expectedRole) {
  const snapshot = await db.ref(`users/${uid}`).get();
  const profile = snapshot.val();
  const role = normalizeRole(
    profile?.role || profile?.userRole || profile?.accountType
  );

  if (!profile || role !== normalizeRole(expectedRole)) {
    throw makeError(
      403,
      `A valid ${expectedRole} profile is required`
    );
  }
}

app.get("/", (req, res) => {
  res.json({
    service: "ParentGuard AI API",
    status: "running",
  });
});

app.get("/health", (req, res) => {
  res.status(200).json({ status: "ok" });
});

// Parent creates a short-lived QR pairing token.
app.post("/createPairingQR", requireRole, async (req, res) => {
  try {
    if (req.role !== "Parent") {
      throw makeError(403, "Only parents can create pairing QR codes");
    }

    await checkProfile(req.uid, "Parent");

    const token = crypto.randomBytes(32).toString("hex");
    const tokenHash = hashToken(token);
    const now = Date.now();
    const expiresAt = now + QR_LIFETIME_MS;

    const tokenRef = db.ref(`pairingQrTokens/${tokenHash}`);

    await tokenRef.set({
      parentUid: req.uid,
      createdAt: now,
      expiresAt,
      used: false,
    });

    console.log("QR pairing token created", {
      parentUid: req.uid,
      expiresAt,
    });

    res.json({
      token,
      expiresAt,
      expiresInSeconds: QR_LIFETIME_MS / 1000,
    });
  } catch (error) {
    console.error("Create QR pairing token failed:", error.message);

    res.status(error.status || 500).json({
      error: error.status
        ? error.message
        : "Could not create QR pairing token",
    });
  }
});

// Child submits the token scanned from the parent's QR code.
app.post("/redeemPairingQR", requireRole, async (req, res) => {
  const childUid = req.uid;

  try {
    if (req.role !== "Child") {
      throw makeError(403, "Only child accounts can scan parent QR codes");
    }

    await checkProfile(childUid, "Child");

    const token = String(req.body?.token ?? "").trim();

    if (!/^[a-f0-9]{64}$/i.test(token)) {
      throw makeError(400, "Invalid QR pairing token");
    }

    const tokenHash = hashToken(token);
    const tokenRef = db.ref(`pairingQrTokens/${tokenHash}`);

    const tokenSnapshot = await tokenRef.get();
    const tokenRecord = tokenSnapshot.val();

    if (!tokenRecord || typeof tokenRecord.parentUid !== "string") {
      throw makeError(400, "QR code is invalid. Ask the parent to generate a new one.");
    }

    if (
      typeof tokenRecord.expiresAt !== "number" ||
      tokenRecord.expiresAt <= Date.now()
    ) {
      throw makeError(400, "QR code has expired. Ask the parent to generate a new one.");
    }

    // Allow re-pairing or retrying by the same child account
    const isAlreadyUsedByThisChild =
      tokenRecord.used === true && tokenRecord.usedBy === childUid;

    if (tokenRecord.used === true && !isAlreadyUsedByThisChild) {
      throw makeError(400, "QR code has already been used. Ask the parent for a new QR code.");
    }

    const parentUid = tokenRecord.parentUid;

    if (parentUid === childUid) {
      throw makeError(400, "A parent account cannot pair with itself");
    }

    await checkProfile(parentUid, "Parent");

    // Check if child is already linked to another parent
    const parentOfSnap = await db.ref(`parentOf/${childUid}`).get();
    const currentParent = parentOfSnap.val();
    if (
      currentParent &&
      currentParent.parentUid &&
      currentParent.parentUid !== parentUid &&
      currentParent.status !== "pending"
    ) {
      throw makeError(409, "This child device is already linked to another parent account.");
    }

    // Mark token as used immediately so it cannot be reused
    await tokenRef.update({
      used: true,
      usedBy: childUid,
      usedAt: Date.now(),
    });

    const linkedAt = Date.now();
    const rawDeviceModel = String(req.body?.deviceModel ?? "").trim();
    const deviceModel = rawDeviceModel.slice(0, 80) || "Android Device";

    let childEmail = "";
    try {
      const childRecord = await auth.getUser(childUid);
      childEmail = childRecord?.email || "";
    } catch (e) {
      console.warn("Could not fetch child email:", e.message);
    }

    let parentEmail = "";
    try {
      const parentRecord = await auth.getUser(parentUid);
      parentEmail = parentRecord?.email || "";
    } catch (e) {
      console.warn("Could not fetch parent email:", e.message);
    }

    // Finalize relationship across all database tables
    await Promise.all([
      db.ref(`parentOf/${childUid}`).set({
        parentUid,
        parentEmail,
        linkedAt,
      }),
      db.ref(`parentChildren/${parentUid}/${childUid}`).set({
        childUid,
        email: childEmail,
        deviceModel,
        linkedAt,
      }),
      db.ref(`users/${childUid}/parentId`).set(parentUid),
      db.ref(`users/${childUid}/parentLinked`).set(true),
      db.ref(`users/${parentUid}/children/${childUid}`).set({
        childUid,
        email: childEmail,
        deviceModel,
        linkedAt,
      }),
    ]);

    console.log("QR parent-child pairing completed successfully", {
      parentUid,
      childUid,
    });

    res.json({
      success: true,
      message: "Parent and child linked successfully",
      parentUid,
      parentEmail,
    });
  } catch (error) {
    console.error("QR pairing failed:", error.message);

    if (!res.headersSent) {
      res.status(error.status || 500).json({
        error: error.status
          ? error.message
          : "Could not complete QR pairing. Please try again.",
      });
    }
  }
});

// Parent unlinks a paired child device.
app.post("/unlinkChild", requireRole, async (req, res) => {
  const parentUid = req.uid;

  try {
    if (req.role !== "Parent") {
      throw makeError(403, "Only parents can unlink child accounts");
    }

    const childUid = String(req.body?.childUid ?? "").trim();
    if (!childUid) {
      throw makeError(400, "childUid is required");
    }

    // Verify parent-child relationship
    const parentOfSnap = await db.ref(`parentOf/${childUid}`).get();
    const parentOfData = parentOfSnap.val();

    if (!parentOfData || parentOfData.parentUid !== parentUid) {
      throw makeError(403, "This child account is not linked to your parent account");
    }

    // Atomically clear relationship across all tables
    await Promise.all([
      db.ref(`parentOf/${childUid}`).remove(),
      db.ref(`parentChildren/${parentUid}/${childUid}`).remove(),
      db.ref(`users/${childUid}/parentId`).remove(),
      db.ref(`users/${childUid}/parentLinked`).set(false),
      db.ref(`users/${parentUid}/children/${childUid}`).remove(),
    ]);

    console.log("Child unlinked successfully", { parentUid, childUid });

    res.json({
      success: true,
      message: "Child device unlinked successfully",
    });
  } catch (error) {
    console.error("Unlink child failed:", error.message);

    if (!res.headersSent) {
      res.status(error.status || 500).json({
        error: error.status ? error.message : "Could not unlink child device",
      });
    }
  }
});

// Registers/refreshes an authenticated device's FCM push token.
app.post("/registerFcmToken", requireRole, async (req, res) => {
  try {
    const token = String(req.body?.token ?? "").trim();
    if (token.length < 20 || token.length > 4096) {
      throw makeError(400, "Invalid FCM token");
    }

    const deviceModel = String(req.body?.deviceModel ?? "").trim().slice(0, 80) || "Android Device";
    const tokenKey = hashToken(token).slice(0, 32);

    await db.ref(`fcmTokens/${req.uid}/${tokenKey}`).set({
      token,
      role: req.role,
      platform: "android",
      deviceModel,
      updatedAt: Date.now(),
    });

    res.json({ success: true });
  } catch (error) {
    console.error("Register FCM token failed:", error.message);
    res.status(error.status || 500).json({
      error: error.status ? error.message : "Could not register FCM token",
    });
  }
});

// Unregisters a device's FCM token (e.g. on sign out) so stale notifications stop.
app.post("/unregisterFcmToken", requireRole, async (req, res) => {
  try {
    const token = String(req.body?.token ?? "").trim();
    if (token.length >= 20) {
      const tokenKey = hashToken(token).slice(0, 32);
      await db.ref(`fcmTokens/${req.uid}/${tokenKey}`).remove();
    }
    res.json({ success: true });
  } catch (error) {
    console.error("Unregister FCM token failed:", error.message);
    res.status(error.status || 500).json({
      error: error.status ? error.message : "Could not unregister FCM token",
    });
  }
});

function formatMinutesLabel(minutes) {
  const m = Math.max(0, Math.floor(Number(minutes) || 0));
  const hours = Math.floor(m / 60);
  const mins = m % 60;
  return `${hours}h ${String(mins).padStart(2, "0")}m`;
}

async function resolveLinkedParent(childUid) {
  const parentOfSnap = await db.ref(`parentOf/${childUid}`).get();
  const parentOfData = parentOfSnap.val();
  if (parentOfData && typeof parentOfData.parentUid === "string" && parentOfData.parentUid) {
    return {
      parentUid: parentOfData.parentUid,
      parentEmail: parentOfData.parentEmail || "",
    };
  }
  const userParentSnap = await db.ref(`users/${childUid}/parentId`).get();
  const fallbackParentUid = userParentSnap.val();
  if (typeof fallbackParentUid === "string" && fallbackParentUid) {
    return { parentUid: fallbackParentUid, parentEmail: "" };
  }
  return { parentUid: "", parentEmail: "" };
}

async function verifyParentOwnsChild(parentUid, childUid) {
  const [parentOfSnap, pcSnap, ucSnap, userParentSnap] = await Promise.all([
    db.ref(`parentOf/${childUid}/parentUid`).get(),
    db.ref(`parentChildren/${parentUid}/${childUid}`).get(),
    db.ref(`users/${parentUid}/children/${childUid}`).get(),
    db.ref(`users/${childUid}/parentId`).get(),
  ]);
  return (
    parentOfSnap.val() === parentUid ||
    pcSnap.exists() ||
    ucSnap.exists() ||
    userParentSnap.val() === parentUid
  );
}

async function createAndPushParentAlert({
  parentUid,
  childUid,
  childEmail,
  type,
  dateStr,
  usedMinutes,
  authoritativeLimit,
}) {
  const dateCompact = dateStr.replace(/-/g, "");
  const childLabel = childEmail || "Your child";

  let alertKey;
  let title;
  let message;

  if (type === "LIMIT_EXCEEDED") {
    alertKey = `limit_${childUid}_${dateCompact}_${authoritativeLimit}`;
    title = "Screen Time Limit Reached";
    message = `${childLabel} has used ${formatMinutesLabel(usedMinutes)}, reaching the daily limit of ${formatMinutesLabel(authoritativeLimit)}.`;
  } else {
    alertKey = `timereq_${childUid}_${dateCompact}_${authoritativeLimit}`;
    title = "Extra Time Request";
    message = `${childLabel} requested 15 extra minutes of screen time allowance.`;
  }

  const alertRef = db.ref(`parentAlerts/${parentUid}/${alertKey}`);
  const now = Date.now();

  const txResult = await alertRef.transaction((current) => {
    if (current !== null) {
      return; // Already exists for this day & limit threshold -> prevent duplicate
    }
    return {
      alertId: alertKey,
      childUid,
      childEmail,
      type,
      title,
      message,
      date: dateStr,
      usedMinutes,
      limitMinutes: authoritativeLimit,
      createdAt: now,
      timestamp: now,
      read: false,
      readAt: null,
      notified: false,
      pushSent: false,
    };
  });

  const createdNewAlert = txResult.committed === true;

  const pushClaim = await alertRef.child("pushSent").transaction((current) => {
    if (current === true) return;
    return true;
  });

  let pushSuccessCount = 0;

  if (pushClaim.committed) {
    const tokensSnap = await db.ref(`fcmTokens/${parentUid}`).get();
    const tokenMap = tokensSnap.val() || {};
    const tokens = [];
    const tokenKeys = [];

    for (const [k, v] of Object.entries(tokenMap)) {
      if (v && typeof v.token === "string" && v.token.length > 20) {
        tokens.push(v.token);
        tokenKeys.push(k);
      }
    }

    if (tokens.length > 0) {
      try {
        const messaging = getMessaging();
        const sendRes = await messaging.sendEachForMulticast({
          tokens,
          notification: { title, body: message },
          data: {
            alertId: alertKey,
            type,
            childUid,
            childEmail,
            usedMinutes: String(usedMinutes),
            limitMinutes: String(authoritativeLimit),
            date: dateStr,
          },
          android: {
            priority: "high",
            notification: {
              channelId: "parentguard_alerts_channel",
              priority: "high",
              sound: "default",
            },
          },
        });

        pushSuccessCount = sendRes.successCount;

        const staleDeletions = [];
        sendRes.responses.forEach((r, idx) => {
          if (!r.success && r.error) {
            const code = r.error.code;
            if (
              code === "messaging/registration-token-not-registered" ||
              code === "messaging/invalid-registration-token"
            ) {
              staleDeletions.push(
                db.ref(`fcmTokens/${parentUid}/${tokenKeys[idx]}`).remove()
              );
            }
          }
        });
        if (staleDeletions.length > 0) {
          await Promise.all(staleDeletions);
        }

        if (pushSuccessCount > 0) {
          await alertRef.child("pushSentAt").set(Date.now());
        } else {
          await alertRef.child("pushSent").set(false);
        }
      } catch (fcmError) {
        console.error("FCM push dispatch failed:", fcmError.message);
        await alertRef.child("pushSent").set(false);
      }
    } else {
      await alertRef.child("pushSent").set(false);
    }
  }

  return {
    alertId: alertKey,
    deduplicated: !createdNewAlert,
    pushSentCount: pushSuccessCount,
  };
}

// Child reports a screen-time limit reached event or time extension request.
// Atomically deduplicates per (childUid, date, limitMinutes, type) and dispatches FCM push to parent.
app.post("/reportUsageAlert", requireRole, async (req, res) => {
  const childUid = req.uid;

  try {
    if (req.role !== "Child") {
      throw makeError(403, "Only child devices can report usage alerts");
    }

    await checkProfile(childUid, "Child");

    const { parentUid } = await resolveLinkedParent(childUid);
    if (!parentUid) {
      throw makeError(403, "Device is not linked to a parent account");
    }

    const type = String(req.body?.type ?? "LIMIT_EXCEEDED").trim();
    if (type !== "LIMIT_EXCEEDED" && type !== "TIME_REQUEST") {
      throw makeError(400, "Unsupported alert type");
    }

    const rawDate = String(req.body?.date ?? "").trim();
    const dateStr = /^\d{4}-\d{2}-\d{2}$/.test(rawDate)
      ? rawDate
      : new Date().toISOString().slice(0, 10);

    const [restrictionsSnap, usageSnap, childUser] = await Promise.all([
      db.ref(`restrictions/${childUid}`).get(),
      db.ref(`deviceUsage/${childUid}`).get(),
      auth.getUser(childUid).catch(() => null),
    ]);

    const restrictions = restrictionsSnap.val() || {};
    const authoritativeLimit = Math.max(0, Math.min(1440, Number(restrictions.dailyLimitMinutes || 0)));
    const usage = usageSnap.val() || {};
    const reportedMinutes = Number(req.body?.usedMinutes);
    const storedMinutes =
      usage.date === dateStr ? Number(usage.totalMinutes || 0) : 0;
    const usedMinutes = Number.isFinite(reportedMinutes)
      ? Math.max(storedMinutes, Math.min(1440, Math.floor(reportedMinutes)))
      : storedMinutes;

    if (type === "LIMIT_EXCEEDED") {
      if (!(authoritativeLimit > 0)) {
        throw makeError(400, "No active daily limit configured for this child");
      }
      if (usedMinutes < authoritativeLimit) {
        throw makeError(400, "Screen time limit has not been reached yet");
      }
    }

    const childEmail = childUser?.email || usage.childEmail || "";
    const result = await createAndPushParentAlert({
      parentUid,
      childUid,
      childEmail,
      type,
      dateStr,
      usedMinutes,
      authoritativeLimit,
    });

    res.json({
      success: true,
      ...result,
    });
  } catch (error) {
    console.error("Report usage alert failed:", error.message);
    if (!res.headersSent) {
      res.status(error.status || 500).json({
        error: error.status ? error.message : "Could not report usage alert",
      });
    }
  }
});

// Child synchronizes screen time & daily status via authenticated Admin SDK (resilient fallback & atomic sync).
app.post("/syncDeviceUsage", requireRole, async (req, res) => {
  const childUid = req.uid;

  try {
    if (req.role !== "Child") {
      throw makeError(403, "Only child devices can sync usage data");
    }

    await checkProfile(childUid, "Child");

    const rawDate = String(req.body?.date ?? "").trim();
    const dateStr = /^\d{4}-\d{2}-\d{2}$/.test(rawDate)
      ? rawDate
      : new Date().toISOString().slice(0, 10);

    const permissionGranted = req.body?.usagePermissionGranted !== false;
    const rawMins = Number(req.body?.totalMinutes ?? 0);
    const totalMinutes = permissionGranted && Number.isFinite(rawMins)
      ? Math.max(0, Math.min(1440, Math.floor(rawMins)))
      : 0;

    const deviceModel = String(req.body?.deviceModel ?? "").trim().slice(0, 80) || "Android Device";
    const timezoneId = String(req.body?.timezoneId ?? "").trim().slice(0, 64) || "UTC";

    const rawApps = Array.isArray(req.body?.topApps) ? req.body.topApps : [];
    const topApps = rawApps.slice(0, 10).map((app) => ({
      packageName: String(app?.packageName ?? "").slice(0, 150),
      appName: String(app?.appName ?? "").slice(0, 80),
      usageMinutes: Math.max(0, Math.min(1440, Math.floor(Number(app?.usageMinutes ?? 0) || 0))),
      percentageOfTotal: Math.max(0, Math.min(100, Math.floor(Number(app?.percentageOfTotal ?? 0) || 0))),
    }));

    const rawWeekly = req.body?.weeklyHistory && typeof req.body.weeklyHistory === "object"
      ? req.body.weeklyHistory
      : {};
    const weeklyHistory = {};
    for (const [k, v] of Object.entries(rawWeekly)) {
      if (/^\d{4}-\d{2}-\d{2}$/.test(k)) {
        weeklyHistory[k] = Math.max(0, Math.min(1440, Math.floor(Number(v) || 0)));
      }
    }

    const [restrictionsSnap, linkInfo, childUser] = await Promise.all([
      db.ref(`restrictions/${childUid}`).get(),
      resolveLinkedParent(childUid),
      auth.getUser(childUid).catch(() => null),
    ]);

    const restrictions = restrictionsSnap.val() || {};
    const dailyLimitMinutes = Math.max(0, Math.min(1440, Number(restrictions.dailyLimitMinutes || 0)));
    const bedtimeEnabled = restrictions.bedtimeEnabled === true;
    const limitExceeded = permissionGranted && dailyLimitMinutes > 0 && totalMinutes >= dailyLimitMinutes;
    const remainingMinutes = dailyLimitMinutes > 0 ? Math.max(0, dailyLimitMinutes - totalMinutes) : 0;
    const dailyStatus = !permissionGranted
      ? "PERMISSION_MISSING"
      : limitExceeded
      ? "LIMIT_REACHED"
      : "ACTIVE";

    const childEmail = childUser?.email || "";
    const now = Date.now();
    const formattedScreenTime = formatMinutesLabel(totalMinutes);

    const payload = {
      childUid,
      childEmail,
      deviceModel,
      date: dateStr,
      totalMinutes,
      formattedScreenTime,
      usagePermissionGranted: permissionGranted,
      dailyStatus,
      limitExceeded,
      dailyLimitMinutes,
      remainingMinutes,
      timezoneId,
      lastSyncedAt: now,
      updatedAt: now,
      topApps,
      weeklyHistory,
    };

    const dailyPayload = {
      date: dateStr,
      totalMinutes,
      formattedScreenTime,
      usagePermissionGranted: permissionGranted,
      dailyStatus,
      limitExceeded,
      dailyLimitMinutes,
      remainingMinutes,
      lastSyncedAt: now,
      topApps,
    };

    const writes = [
      db.ref(`deviceUsage/${childUid}`).set(payload),
      db.ref(`dailyUsage/${childUid}/${dateStr}`).set(dailyPayload),
    ];

    if (linkInfo.parentUid) {
      const childMeta = {
        childUid,
        deviceModel,
        screenTimeMinutes: totalMinutes,
        formattedScreenTime,
        lastActive: now,
      };
      if (childEmail) {
        childMeta.email = childEmail;
      }
      writes.push(
        db.ref(`parentChildren/${linkInfo.parentUid}/${childUid}`).update(childMeta),
        db.ref(`users/${linkInfo.parentUid}/children/${childUid}`).update(childMeta)
      );
    }

    await Promise.all(writes);

    if (limitExceeded && linkInfo.parentUid) {
      await createAndPushParentAlert({
        parentUid: linkInfo.parentUid,
        childUid,
        childEmail,
        type: "LIMIT_EXCEEDED",
        dateStr,
        usedMinutes: totalMinutes,
        authoritativeLimit: dailyLimitMinutes,
      });
    }

    res.json({
      success: true,
      lastSyncedAt: now,
      dailyLimitMinutes,
      bedtimeEnabled,
      limitExceeded,
      parentLinked: Boolean(linkInfo.parentUid),
      parentUid: linkInfo.parentUid,
      parentEmail: linkInfo.parentEmail,
    });
  } catch (error) {
    console.error("Sync device usage failed:", error.message);
    res.status(error.status || 500).json({
      error: error.status ? error.message : "Could not sync device usage",
    });
  }
});

// Child fetches current parent link and restrictions safely via Admin SDK fallback.
app.post("/childSyncState", requireRole, async (req, res) => {
  const childUid = req.uid;

  try {
    if (req.role !== "Child") {
      throw makeError(403, "Only child accounts can fetch child sync state");
    }

    const [linkInfo, restSnap] = await Promise.all([
      resolveLinkedParent(childUid),
      db.ref(`restrictions/${childUid}`).get(),
    ]);

    let parentEmail = linkInfo.parentEmail;
    if (!parentEmail && linkInfo.parentUid) {
      const pRec = await auth.getUser(linkInfo.parentUid).catch(() => null);
      parentEmail = pRec?.email || "";
    }

    const rest = restSnap.val() || {};
    res.json({
      success: true,
      parentLinked: Boolean(linkInfo.parentUid),
      parentUid: linkInfo.parentUid,
      parentEmail,
      dailyLimitMinutes: Number(rest.dailyLimitMinutes || 0),
      bedtimeEnabled: rest.bedtimeEnabled === true,
      updatedAt: Number(rest.updatedAt || 0),
    });
  } catch (error) {
    res.status(error.status || 500).json({
      error: error.status ? error.message : "Could not fetch child sync state",
    });
  }
});

// Parent updates restrictions for a linked child safely via Admin SDK.
app.post("/updateChildRestrictions", requireRole, async (req, res) => {
  const parentUid = req.uid;

  try {
    if (req.role !== "Parent") {
      throw makeError(403, "Only parents can update child screen-time limits");
    }

    const childUid = String(req.body?.childUid ?? "").trim();
    if (!childUid) {
      throw makeError(400, "childUid is required");
    }

    const linked = await verifyParentOwnsChild(parentUid, childUid);
    if (!linked) {
      throw makeError(403, "This child account is not linked to your parent account");
    }

    const rawLimit = Number(req.body?.dailyLimitMinutes);
    if (!Number.isFinite(rawLimit) || rawLimit < 0 || rawLimit > 1440) {
      throw makeError(400, "dailyLimitMinutes must be between 0 and 1440");
    }

    const dailyLimitMinutes = Math.floor(rawLimit);
    const bedtimeEnabled = req.body?.bedtimeEnabled === true;
    const now = Date.now();

    const payload = {
      dailyLimitMinutes,
      limitEnabled: dailyLimitMinutes > 0,
      bedtimeEnabled,
      updatedBy: parentUid,
      updatedAt: now,
    };

    await db.ref(`restrictions/${childUid}`).update(payload);

    res.json({
      success: true,
      ...payload,
    });
  } catch (error) {
    console.error("Update child restrictions failed:", error.message);
    res.status(error.status || 500).json({
      error: error.status ? error.message : "Could not update restrictions",
    });
  }
});

// Parent marks an alert read or unread cleanly without deleting dedup records.
app.post("/acknowledgeAlert", requireRole, async (req, res) => {
  const parentUid = req.uid;

  try {
    if (req.role !== "Parent") {
      throw makeError(403, "Only parents can acknowledge parent alerts");
    }

    const alertId = String(req.body?.alertId ?? "").trim();
    if (!alertId || /[.#$/\[\]]/.test(alertId)) {
      throw makeError(400, "Valid alertId is required");
    }

    const read = req.body?.read !== false;
    const alertRef = db.ref(`parentAlerts/${parentUid}/${alertId}`);
    const snap = await alertRef.get();
    if (!snap.exists()) {
      throw makeError(404, "Alert not found");
    }

    await alertRef.update({
      read,
      readAt: read ? Date.now() : null,
      notified: true,
    });

    res.json({ success: true, alertId, read });
  } catch (error) {
    res.status(error.status || 500).json({
      error: error.status ? error.message : "Could not update alert status",
    });
  }
});

// Parent fetches linked devices, selected child usage, restrictions, and alerts via Admin SDK fallback.
app.post("/parentUsageSummary", requireRole, async (req, res) => {
  const parentUid = req.uid;

  try {
    if (req.role !== "Parent") {
      throw makeError(403, "Only parents can access child monitoring summaries");
    }

    const [pcSnap, ucSnap, alertsSnap] = await Promise.all([
      db.ref(`parentChildren/${parentUid}`).get(),
      db.ref(`users/${parentUid}/children`).get(),
      db.ref(`parentAlerts/${parentUid}`).get(),
    ]);

    const childrenMap = {};
    const pcVal = pcSnap.val() || {};
    const ucVal = ucSnap.val() || {};
    for (const [uid, data] of Object.entries(pcVal)) {
      childrenMap[uid] = {
        uid,
        email: data?.email || data?.childEmail || "",
        deviceModel: data?.deviceModel || "Android Device",
        linkedAt: Number(data?.linkedAt || 0),
        lastActive: Number(data?.lastActive || 0),
      };
    }
    for (const [uid, data] of Object.entries(ucVal)) {
      const existing = childrenMap[uid] || {};
      childrenMap[uid] = {
        uid,
        email: existing.email || data?.email || data?.childEmail || "",
        deviceModel: existing.deviceModel || data?.deviceModel || "Android Device",
        linkedAt: Number(existing.linkedAt || data?.linkedAt || 0),
        lastActive: Number(existing.lastActive || data?.lastActive || 0),
      };
    }

    const children = Object.values(childrenMap).sort(
      (a, b) => Math.max(b.lastActive, b.linkedAt) - Math.max(a.lastActive, a.linkedAt)
    );

    const requestedChildUid = String(req.body?.childUid ?? "").trim();
    const targetChildUid =
      requestedChildUid && childrenMap[requestedChildUid]
        ? requestedChildUid
        : children[0]?.uid || "";

    let usage = null;
    let restrictions = null;
    if (targetChildUid) {
      const [uSnap, rSnap] = await Promise.all([
        db.ref(`deviceUsage/${targetChildUid}`).get(),
        db.ref(`restrictions/${targetChildUid}`).get(),
      ]);
      usage = uSnap.val();
      restrictions = rSnap.val();
    }

    const alertsVal = alertsSnap.val() || {};
    const alerts = Object.entries(alertsVal)
      .map(([alertId, data]) => ({ alertId, ...(data || {}) }))
      .sort((a, b) => Number(b.timestamp || 0) - Number(a.timestamp || 0));

    res.json({
      success: true,
      children,
      selectedChildUid: targetChildUid,
      usage,
      restrictions,
      alerts,
    });
  } catch (error) {
    console.error("Parent usage summary failed:", error.message);
    res.status(error.status || 500).json({
      error: error.status ? error.message : "Could not load parent usage summary",
    });
  }
});

app.use((err, req, res, next) => {
  console.error("Unhandled API error:", err.message);

  if (res.headersSent) {
    return next(err);
  }

  res.status(500).json({
    error: "Internal server error",
  });
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`ParentGuard AI API listening on port ${PORT}`);
});
