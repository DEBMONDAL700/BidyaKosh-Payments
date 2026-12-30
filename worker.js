/**
 * BidyaKosh Payment Worker (Production-Hardened)
 * Cloudflare Workers - zero npm dependencies
 *
 * Required Secrets (Cloudflare Worker -> Settings -> Variables and Secrets):
 *   1. RAZORPAY_KEY_ID
 *   2. RAZORPAY_KEY_SECRET
 *   3. FIREBASE_WEB_API_KEY   (also accepts FIREBASE_API_KEY)
 *   4. FIREBASE_PROJECT_ID    ("bidyakosh-c92cb")
 *   5. FIREBASE_CLIENT_EMAIL  ("firebase-adminsdk-fbsvc@bidyakosh-c92cb.iam.gserviceaccount.com")
 *   6. FIREBASE_PRIVATE_KEY
 *
 * Required Text Variable:
 *   - ALLOWED_ORIGIN = https://bidyakosh-app.netlify.app
 */

const PRODUCTS = {
  premium_30d: {
    amount: 4900,
    currency: "INR",
    description: "BidyaKosh Premium - 30 Days"
  },
  note: {
    amount: 4900,
    currency: "INR",
    description: "BidyaKosh Subject Notes"
  },
  certificate: {
    amount: 4900,
    currency: "INR",
    description: "BidyaKosh Official Certificate"
  }
};

const VALID_SUBJECTS = [
  "bengali",
  "english",
  "mathematics",
  "history",
  "geography",
  "physical",
  "life"
];

const GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token";
const FIRESTORE_SCOPE = "https://www.googleapis.com/auth/datastore";

let cachedGoogleToken = null;
let cachedGoogleTokenExpiry = 0;

function json(data, status, origin) {
  const headers = {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff"
  };

  if (origin) {
    headers["Access-Control-Allow-Origin"] = origin;
    headers["Vary"] = "Origin";
  }

  return new Response(JSON.stringify(data), {
    status: status || 200,
    headers
  });
}

function corsHeaders(origin) {
  return {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin"
  };
}

function errorResponse(message, status, origin) {
  return json({ success: false, ok: false, error: message }, status || 400, origin);
}

function base64UrlEncode(input) {
  const bytes = typeof input === "string"
    ? new TextEncoder().encode(input)
    : new Uint8Array(input);

  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }

  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function hex(buffer) {
  return Array.from(new Uint8Array(buffer))
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  if (a.length !== b.length) return false;

  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function decodeJwtPayload(token) {
  try {
    const part = token.split(".")[1];
    const normalized = part.replace(/-/g, "+").replace(/_/g, "/");
    return JSON.parse(atob(normalized));
  } catch {
    return null;
  }
}

function getBearerToken(request) {
  const header = request.headers.get("Authorization") || "";
  const match = header.match(/^Bearer\s+(.+)$/i);
  return match ? match[1].trim() : null;
}

async function readJson(request) {
  const contentLength = Number(request.headers.get("Content-Length") || 0);
  if (contentLength > 12000) {
    throw new Error("Request body too large.");
  }

  const text = await request.text();
  if (!text || text.length > 12000) {
    throw new Error("Invalid request body.");
  }

  return JSON.parse(text);
}

/* ---------------- Firebase Authentication ---------------- */

async function verifyFirebaseUser(request, env) {
  const idToken = getBearerToken(request);
  if (!idToken) {
    throw new Error("Authentication required.");
  }

  const apiKey = env.FIREBASE_WEB_API_KEY || env.FIREBASE_API_KEY;
  if (!apiKey) {
    throw new Error("Server misconfigured: Firebase Web API key missing.");
  }

  const response = await fetch(
    "https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=" +
      encodeURIComponent(apiKey),
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ idToken })
    }
  );

  const data = await response.json().catch(() => ({}));

  if (!response.ok || !data.users || !data.users[0]) {
    throw new Error("Invalid or expired Firebase session. Please sign in again.");
  }

  const user = data.users[0];

  if (user.disabled === true) {
    throw new Error("This account is disabled.");
  }

  const claims = decodeJwtPayload(idToken);
  if (claims && user.validSince && claims.auth_time) {
    const validSince = Number(user.validSince);
    if (Number.isFinite(validSince) && Number(claims.auth_time) < validSince) {
      throw new Error("Session revoked. Please sign in again.");
    }
  }

  return {
    uid: user.localId,
    email: user.email || "",
    name: user.displayName || ""
  };
}

/* ---------------- Razorpay ---------------- */

function razorpayAuth(env) {
  return "Basic " + btoa(
    env.RAZORPAY_KEY_ID + ":" + env.RAZORPAY_KEY_SECRET
  );
}

async function razorpayRequest(path, method, body, env) {
  const response = await fetch("https://api.razorpay.com/v1" + path, {
    method: method || "GET",
    headers: {
      "Authorization": razorpayAuth(env),
      "Content-Type": "application/json"
    },
    body: body ? JSON.stringify(body) : undefined
  });

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    throw new Error(
      "Payment provider request failed (" + response.status + ")."
    );
  }

  return data;
}

async function createRazorpayOrder(user, body, env) {
  const productType = body.productType;
  const product = PRODUCTS[productType];

  if (!product) {
    throw new Error("Invalid product type.");
  }

  let subjectId = "";

  if (productType === "note") {
    subjectId = String(body.subjectId || "").trim().toLowerCase();
    if (subjectId === "math") subjectId = "mathematics";
    if (subjectId === "physical-science") subjectId = "physical";
    if (subjectId === "life-science") subjectId = "life";

    if (!VALID_SUBJECTS.includes(subjectId)) {
      throw new Error("Invalid subject selection.");
    }
  }

  const receipt = "bk_" + crypto.randomUUID().replace(/-/g, "");

  const order = await razorpayRequest(
    "/orders",
    "POST",
    {
      amount: product.amount,
      currency: product.currency,
      receipt,
      notes: {
        uid: user.uid,
        productType,
        subjectId
      }
    },
    env
  );

  if (!order.id || order.amount !== product.amount ||
      order.currency !== product.currency) {
    throw new Error("Could not create a valid payment order.");
  }

  return {
    success: true,
    ok: true,
    keyId: env.RAZORPAY_KEY_ID,
    orderId: order.id,
    amount: product.amount,
    currency: product.currency,
    productType,
    subjectId,
    description: product.description
  };
}

async function verifyRazorpaySignature(orderId, paymentId, signature, env) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(env.RAZORPAY_KEY_SECRET),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const message = orderId + "|" + paymentId;
  const signed = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(message)
  );

  return safeEqual(hex(signed), signature.toLowerCase());
}

/* ---------------- Google Service Account OAuth ---------------- */

function pemToArrayBuffer(pem) {
  const normalized = String(pem || "")
    .replace(/\\n/g, "\n")
    .replace(/\r/g, "")
    .trim();

  const body = normalized
    .replace("-----BEGIN PRIVATE KEY-----", "")
    .replace("-----END PRIVATE KEY-----", "")
    .replace(/\s/g, "");

  if (!body) {
    throw new Error("Invalid Firebase private key.");
  }

  const binary = atob(body);
  const bytes = new Uint8Array(binary.length);

  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }

  return bytes.buffer;
}

async function getGoogleAccessToken(env) {
  const now = Math.floor(Date.now() / 1000);

  if (cachedGoogleToken && cachedGoogleTokenExpiry > now + 60) {
    return cachedGoogleToken;
  }

  const header = { alg: "RS256", typ: "JWT" };
  const payload = {
    iss: env.FIREBASE_CLIENT_EMAIL,
    scope: FIRESTORE_SCOPE,
    aud: GOOGLE_TOKEN_URL,
    iat: now,
    exp: now + 3600
  };

  const unsigned =
    base64UrlEncode(JSON.stringify(header)) + "." +
    base64UrlEncode(JSON.stringify(payload));

  const privateKey = await crypto.subtle.importKey(
    "pkcs8",
    pemToArrayBuffer(env.FIREBASE_PRIVATE_KEY),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    privateKey,
    new TextEncoder().encode(unsigned)
  );

  const assertion = unsigned + "." + base64UrlEncode(signature);

  const response = await fetch(GOOGLE_TOKEN_URL, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion
    })
  });

  const data = await response.json().catch(() => ({}));

  if (!response.ok || !data.access_token) {
    throw new Error("Could not authenticate with Google.");
  }

  cachedGoogleToken = data.access_token;
  cachedGoogleTokenExpiry = now + Number(data.expires_in || 3600);

  return cachedGoogleToken;
}

/* ---------------- Firestore REST ---------------- */

function firestoreBase(env) {
  return (
    "https://firestore.googleapis.com/v1/projects/" +
    encodeURIComponent(env.FIREBASE_PROJECT_ID) +
    "/databases/(default)/documents"
  );
}

function firestoreDocumentName(path, env) {
  return (
    "projects/" + env.FIREBASE_PROJECT_ID +
    "/databases/(default)/documents/" + path
  );
}

async function firestoreGet(path, accessToken, env) {
  const response = await fetch(
    firestoreBase(env) + "/" + path,
    { headers: { "Authorization": "Bearer " + accessToken } }
  );

  if (response.status === 404) return null;

  if (!response.ok) {
    throw new Error("Could not read record from Firestore.");
  }

  return await response.json();
}

function readStringArray(field) {
  if (!field || !field.arrayValue || !Array.isArray(field.arrayValue.values)) {
    return [];
  }

  return field.arrayValue.values
    .map(item => item.stringValue)
    .filter(value => typeof value === "string");
}

function readTimestampMillis(field) {
  if (!field) return 0;
  if (field.timestampValue) {
    const val = Date.parse(field.timestampValue);
    return Number.isFinite(val) ? val : 0;
  }
  if (field.integerValue) {
    const num = Number(field.integerValue);
    return Number.isFinite(num) ? num : 0;
  }
  return 0;
}

async function grantEntitlement(user, order, payment, product, accessToken, env) {
  const paymentPath = "payments/" + payment.id;
  const userPath = "users/" + user.uid;

  const existingPayment = await firestoreGet(paymentPath, accessToken, env);
  if (existingPayment) {
    throw new Error("This payment has already been processed.");
  }

  const userDocument = await firestoreGet(userPath, accessToken, env);
  const fields = (userDocument && userDocument.fields) ? userDocument.fields : {};
  const userDocumentName = firestoreDocumentName(userPath, env);
  const paymentDocumentName = firestoreDocumentName(paymentPath, env);

  const paymentFields = {
    uid: { stringValue: user.uid },
    paymentId: { stringValue: payment.id },
    orderId: { stringValue: order.id },
    productType: { stringValue: product.type },
    subjectId: { stringValue: product.subjectId || "" },
    amount: { integerValue: String(product.amount) },
    currency: { stringValue: "INR" },
    status: { stringValue: "captured" },
    createdAt: { timestampValue: new Date().toISOString() }
  };

  const writes = [
    {
      update: {
        name: paymentDocumentName,
        fields: paymentFields
      },
      currentDocument: { exists: false }
    }
  ];

  const userUpdateFields = {};
  const updateMask = [];
  let nextPremiumUntil = null;

  if (!userDocument) {
    userUpdateFields.email = { stringValue: user.email || "" };
    userUpdateFields.name = { stringValue: user.name || "BidyaKosh Student" };
    updateMask.push("email", "name");
  }

  if (product.type === "premium_30d") {
    const oldExpiry = readTimestampMillis(fields.premiumUntil);
    const baseTime = Math.max(Date.now(), oldExpiry);
    nextPremiumUntil = new Date(baseTime + 30 * 24 * 60 * 60 * 1000);

    userUpdateFields.premiumUntil = {
      timestampValue: nextPremiumUntil.toISOString()
    };
    updateMask.push("premiumUntil");
  }

  if (product.type === "note") {
    const currentNotes = readStringArray(fields.purchasedNotes);
    if (!currentNotes.includes(product.subjectId)) {
      currentNotes.push(product.subjectId);
    }

    userUpdateFields.purchasedNotes = {
      arrayValue: {
        values: currentNotes.map(value => ({ stringValue: value }))
      }
    };
    updateMask.push("purchasedNotes");
  }

  if (product.type === "certificate") {
    userUpdateFields.certificateUnlocked = { booleanValue: true };
    updateMask.push("certificateUnlocked");
  }

  const userWrite = {
    update: {
      name: userDocumentName,
      fields: userUpdateFields
    },
    updateMask: { fieldPaths: updateMask }
  };

  if (userDocument && userDocument.updateTime) {
    userWrite.currentDocument = { updateTime: userDocument.updateTime };
  }

  writes.push(userWrite);

  const response = await fetch(firestoreBase(env) + ":commit", {
    method: "POST",
    headers: {
      "Authorization": "Bearer " + accessToken,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({ writes })
  });

  if (!response.ok) {
    if (response.status === 409 || response.status === 400) {
      throw new Error("Payment could not be applied safely. Please contact support with your payment ID.");
    }
    throw new Error("Firestore could not save the verified payment.");
  }

  return {
    success: true,
    ok: true,
    message: "Payment verified and access updated.",
    productType: product.type,
    subjectId: product.subjectId || null,
    premiumUntil: nextPremiumUntil ? nextPremiumUntil.toISOString() : null
  };
}

/* ---------------- Verify Payment ---------------- */

async function verifyPayment(user, body, env) {
  const orderId = String(body.razorpay_order_id || "").trim();
  const paymentId = String(body.razorpay_payment_id || "").trim();
  const signature = String(body.razorpay_signature || "").trim();

  if (!orderId || !paymentId || !/^[a-f0-9]{64}$/i.test(signature)) {
    throw new Error("Missing or invalid payment verification details.");
  }

  const signatureValid = await verifyRazorpaySignature(
    orderId,
    paymentId,
    signature,
    env
  );

  if (!signatureValid) {
    throw new Error("Payment signature verification failed.");
  }

  const order = await razorpayRequest(
    "/orders/" + encodeURIComponent(orderId),
    "GET",
    null,
    env
  );

  const payment = await razorpayRequest(
    "/payments/" + encodeURIComponent(paymentId),
    "GET",
    null,
    env
  );

  const productType = order.notes && order.notes.productType;
  const productConfig = PRODUCTS[productType];

  if (!productConfig) {
    throw new Error("Unknown product on payment order.");
  }

  const ownerUid = order.notes && order.notes.uid;
  const subjectId = (order.notes && order.notes.subjectId) || "";

  if (ownerUid !== user.uid) {
    throw new Error("This payment order does not belong to this account.");
  }

  if (productType === "note" && !VALID_SUBJECTS.includes(subjectId)) {
    throw new Error("Invalid subject on payment order.");
  }

  if (order.amount !== productConfig.amount ||
      order.currency !== productConfig.currency ||
      order.id !== orderId ||
      order.status !== "paid") {
    throw new Error("Order amount, currency, or status is invalid.");
  }

  if (payment.id !== paymentId ||
      payment.order_id !== orderId ||
      payment.status !== "captured" ||
      payment.amount !== productConfig.amount ||
      payment.currency !== productConfig.currency) {
    throw new Error("Payment is not captured or does not match the order.");
  }

  const accessToken = await getGoogleAccessToken(env);

  return await grantEntitlement(
    user,
    order,
    payment,
    {
      type: productType,
      subjectId,
      amount: productConfig.amount
    },
    accessToken,
    env
  );
}

/* ---------------- Router ---------------- */

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const origin = request.headers.get("Origin");
    const envOrigin = String(env.ALLOWED_ORIGIN || "").trim().replace(/\/+$/, "").toLowerCase();
    const allowedSet = new Set([
      "https://bidyakosh-app.netlify.app",
      "https://bidyakosh-c92cb.web.app"
    ]);
    if (envOrigin) allowedSet.add(envOrigin);

    const normOrigin = origin ? origin.trim().replace(/\/+$/, "").toLowerCase() : "";
    const isNetlifyDeploy = /^https:\/\/(?:[a-z0-9-]+--)?bidyakosh-app\.netlify\.app$/.test(normOrigin);
    const isAllowed = !origin || allowedSet.has(normOrigin) || isNetlifyDeploy;

    if (!isAllowed) {
      return errorResponse("Origin not allowed.", 403);
    }

    const responseOrigin = origin ? origin.trim().replace(/\/+$/, "") : null;

    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: corsHeaders(responseOrigin || "https://bidyakosh-app.netlify.app")
      });
    }

    try {
      if (url.pathname === "/health" && request.method === "GET") {
        return json({
          success: true,
          ok: true,
          service: "BidyaKosh Payment Worker",
          status: "online"
        }, 200, responseOrigin);
      }

      if (url.pathname === "/create-order" && request.method === "POST") {
        const user = await verifyFirebaseUser(request, env);
        const body = await readJson(request);
        const result = await createRazorpayOrder(user, body, env);
        return json(result, 200, responseOrigin);
      }

      if (url.pathname === "/verify-payment" && request.method === "POST") {
        const user = await verifyFirebaseUser(request, env);
        const body = await readJson(request);
        const result = await verifyPayment(user, body, env);
        return json(result, 200, responseOrigin);
      }

      return errorResponse("Route not found.", 404, responseOrigin);
    } catch (error) {
      const message = error && error.message
        ? error.message
        : "Unexpected server error.";

      const status = /Authentication required|Invalid or expired|Session revoked/.test(message)
        ? 401
        : 400;

      return errorResponse(message, status, responseOrigin);
    }
  }
};
