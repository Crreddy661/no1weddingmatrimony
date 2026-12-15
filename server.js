require('dotenv').config();
const express = require('express');
const { initializeApp, cert, getApps } = require('firebase-admin/app');
const { getAuth } = require('firebase-admin/auth');
const { getFirestore, FieldValue } = require('firebase-admin/firestore');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const crypto = require('crypto');
const fs = require('fs');

const app = express();
app.set('trust proxy', 1);
app.use(helmet());
app.use(express.json());

const allowedOrigins = (process.env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean);
app.use(cors({
  origin: (origin, cb) => {
    if (!origin || allowedOrigins.includes(origin) || origin.startsWith('http://localhost') || origin.startsWith('http://127.0.0.1')) {
      return cb(null, true);
    }
    return cb(new Error('Not allowed by CORS'));
  }
}));

if (!getApps().length) {
  const keyPath = process.env.GOOGLE_APPLICATION_CREDENTIALS || './serviceAccountKey.json';
  if (process.env.FIREBASE_SERVICE_ACCOUNT_JSON) {
    const serviceAccount = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT_JSON);
    initializeApp({
      credential: cert(serviceAccount),
      projectId: process.env.FIREBASE_PROJECT_ID || 'no1-wedding-matrimony'
    });
    console.log('SUCCESS: Firebase Admin initialized from FIREBASE_SERVICE_ACCOUNT_JSON env');
  } else if (fs.existsSync(keyPath)) {
    const serviceAccount = require(keyPath);
    initializeApp({
      credential: cert(serviceAccount),
      projectId: process.env.FIREBASE_PROJECT_ID || 'no1-wedding-matrimony'
    });
    console.log('SUCCESS: Firebase Admin initialized with serviceAccountKey.json');
  } else {
    console.error('ERROR: Firebase Admin credentials not found!');
  }
}

const db = getFirestore();
const auth = getAuth();

const otpLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 15,
  message: { success: false, message: 'Too many OTP requests. Please try again after 15 minutes.' }
});

async function sendEmailViaBrevo({ senderName, toEmail, subject, htmlContent }) {
  if (!process.env.BREVO_API_KEY) {
    throw new Error('BREVO_API_KEY is missing in Render Environment Variables');
  }
  const senderEmail = process.env.BREVO_SENDER_EMAIL || 'crreddy661@gmail.com';
  const response = await fetch('https://api.brevo.com/v3/smtp/email', {
    method: 'POST',
    headers: {
      'accept': 'application/json',
      'api-key': process.env.BREVO_API_KEY.trim(),
      'content-type': 'application/json'
    },
    body: JSON.stringify({
      sender: { name: senderName, email: senderEmail },
      to: [{ email: toEmail }],
      subject,
      htmlContent
    })
  });

  if (!response.ok) {
    const errorDetail = await response.text();
    throw new Error(`Brevo API (${response.status}): ${errorDetail}`);
  }
}

function hashOtp(otp, email) {
  return crypto.createHash('sha256').update(`${email}:${otp}:${process.env.BREVO_API_KEY || process.env.SMTP_PASS || 'salt'}`).digest('hex');
}

async function findActiveMasterAdmin(uid, email) {
  let doc = await db.collection('admin_accounts').doc(uid).get();
  if (doc.exists) return { id: doc.id, collection: 'admin_accounts', data: doc.data() };
  doc = await db.collection('admins').doc(uid).get();
  if (doc.exists) return { id: doc.id, collection: 'admins', data: doc.data() };
  const q1 = await db.collection('admin_accounts').where('email', '==', email).limit(1).get();
  if (!q1.empty) return { id: q1.docs[0].id, collection: 'admin_accounts', data: q1.docs[0].data() };
  const q2 = await db.collection('admins').where('email', '==', email).limit(1).get();
  if (!q2.empty) return { id: q2.docs[0].id, collection: 'admins', data: q2.docs[0].data() };
  return null;
}

app.get('/api/health', (req, res) => {
  res.json({ status: 'OK', service: 'NO1 Wedding Matrimony Security Backend', timestamp: new Date().toISOString() });
});

// ================= MASTER ADMIN OTP =================
app.post('/api/admin/send-otp', otpLimiter, async (req, res) => {
  try {
    const authHeader = req.headers.authorization || '';
    if (!authHeader.startsWith('Bearer ')) return res.status(401).json({ success: false, message: 'Missing authentication token.' });
    const decoded = await auth.verifyIdToken(authHeader.split('Bearer ')[1]);
    const email = (decoded.email || '').toLowerCase().trim();
    if (!email) return res.status(400).json({ success: false, message: 'Authenticated user has no email.' });

    const adminRecord = await findActiveMasterAdmin(decoded.uid, email);
    if (!adminRecord || !['Active', 'active'].includes(adminRecord.data.status || 'Active')) {
      return res.status(403).json({ success: false, message: 'Access Denied: Not an authorized Master Admin.' });
    }

    const otpRef = db.collection('admin_otp_sessions').doc(decoded.uid);
    const existingOtp = await otpRef.get();
    if (existingOtp.exists) {
      const lastSent = existingOtp.data().lastSentAt?.toMillis() || 0;
      if (Date.now() - lastSent < 60 * 1000) {
        const waitSec = Math.ceil((60 * 1000 - (Date.now() - lastSent)) / 1000);
        return res.status(429).json({ success: false, message: `Please wait ${waitSec}s before requesting a new OTP.` });
      }
    }

    const otp = crypto.randomInt(100000, 999999).toString();
    await otpRef.set({
      uid: decoded.uid,
      email,
      otpHash: hashOtp(otp, email),
      expiresAt: Date.now() + 5 * 60 * 1000,
      attempts: 0,
      lastSentAt: FieldValue.serverTimestamp()
    });

    await sendEmailViaBrevo({
      senderName: 'NO1 WEDDING MATRIMONY Security',
      toEmail: email,
      subject: 'Master Admin Login Verification OTP - NO1 WEDDING MATRIMONY',
      htmlContent: `<div style="font-family:Arial,sans-serif;max-width:480px;margin:auto;border:2px solid #D4AF37;border-radius:12px;padding:24px;background:#FFFDF7;"><h2 style="color:#6B0F1A;text-align:center;">NO1 WEDDING MATRIMONY</h2><p>Your Master Admin Login Verification Code is:</p><div style="font-size:32px;font-weight:bold;letter-spacing:6px;text-align:center;color:#6B0F1A;padding:16px;background:#F9EED2;border-radius:8px;margin:16px 0;">${otp}</div><p style="font-size:13px;color:#555;">Expires in 5 minutes. Max 3 attempts.</p></div>`
    });

    await db.collection('audit_logs').add({
      category: 'AdminLogin', action: 'Master Admin OTP Sent', module: 'Backend Auth',
      targetId: email, performedBy: decoded.uid, timestamp: FieldValue.serverTimestamp()
    });
    return res.json({ success: true, message: `OTP sent to ${email}. Valid for 5 minutes.` });
  } catch (err) {
    console.error('Send Admin OTP Error:', err);
    return res.status(500).json({ success: false, message: 'Failed to send OTP: ' + err.message });
  }
});

app.post('/api/admin/verify-otp', otpLimiter, async (req, res) => {
  try {
    const authHeader = req.headers.authorization || '';
    if (!authHeader.startsWith('Bearer ')) return res.status(401).json({ success: false, message: 'Missing authentication token.' });
    const decoded = await auth.verifyIdToken(authHeader.split('Bearer ')[1]);
    const email = (decoded.email || '').toLowerCase().trim();
    const { otp } = req.body;
    if (!otp || otp.toString().trim().length !== 6) return res.status(400).json({ success: false, message: 'Enter a valid 6-digit OTP.' });

    const otpRef = db.collection('admin_otp_sessions').doc(decoded.uid);
    const otpDoc = await otpRef.get();
    if (!otpDoc.exists) return res.status(400).json({ success: false, message: 'No active OTP request found.' });

    const session = otpDoc.data();
    if (Date.now() > session.expiresAt) { await otpRef.delete(); return res.status(400).json({ success: false, message: 'OTP expired.' }); }
    if ((session.attempts || 0) >= 3) { await otpRef.delete(); return res.status(429).json({ success: false, message: 'Max 3 attempts exceeded.' }); }

    if (hashOtp(otp.toString().trim(), email) !== session.otpHash) {
      await otpRef.update({ attempts: FieldValue.increment(1) });
      return res.status(400).json({ success: false, message: `Invalid OTP. ${2 - (session.attempts || 0)} attempt(s) left.` });
    }

    const adminRecord = await findActiveMasterAdmin(decoded.uid, email);
    const role = adminRecord?.data?.role || 'Super Admin';
    await auth.setCustomUserClaims(decoded.uid, { role: 'master_admin', adminLevel: role });
    if (adminRecord && adminRecord.id !== decoded.uid) {
      await db.collection('admin_accounts').doc(decoded.uid).set({ ...adminRecord.data, uid: decoded.uid }, { merge: true });
    }
    await otpRef.delete();

    await db.collection('audit_logs').add({
      category: 'AdminLogin', action: 'Master Admin OTP Verified', module: 'Backend Auth',
      targetId: email, performedBy: decoded.uid, timestamp: FieldValue.serverTimestamp()
    });
    return res.json({ success: true, message: 'OTP Verified.', adminProfile: { uid: decoded.uid, email, name: adminRecord?.data?.name || 'Master Admin', role } });
  } catch (err) {
    console.error('Verify Admin OTP Error:', err);
    return res.status(500).json({ success: false, message: 'OTP verification failed.' });
  }
});

// ================= CUSTOMER REGISTRATION EMAIL OTP =================
app.post('/api/customer/send-otp', otpLimiter, async (req, res) => {
  try {
    const email = (req.body.email || '').toLowerCase().trim();
    if (!email || !email.includes('@')) {
      return res.status(400).json({ success: false, message: 'Please enter a valid Email ID.' });
    }

    const existing = await db.collection('profiles').where('email', '==', email).limit(1).get();
    if (!existing.empty) {
      return res.status(409).json({ success: false, message: 'This Email ID is already registered. Please Login instead.' });
    }

    const otpRef = db.collection('email_otps').doc(email);
    const existingOtp = await otpRef.get();
    if (existingOtp.exists) {
      const lastSent = existingOtp.data().lastSentAt?.toMillis() || 0;
      if (Date.now() - lastSent < 45 * 1000) {
        const waitSec = Math.ceil((45 * 1000 - (Date.now() - lastSent)) / 1000);
        return res.status(429).json({ success: false, message: `Please wait ${waitSec}s before requesting a new OTP.` });
      }
    }

    const otp = crypto.randomInt(100000, 999999).toString();
    await otpRef.set({
      email,
      otpHash: hashOtp(otp, email),
      expiresAt: Date.now() + 10 * 60 * 1000,
      attempts: 0,
      verified: false,
      lastSentAt: FieldValue.serverTimestamp()
    });

    await sendEmailViaBrevo({
      senderName: 'NO1 WEDDING MATRIMONY',
      toEmail: email,
      subject: 'Registration Email Verification OTP - NO1 WEDDING MATRIMONY',
      htmlContent: `<div style="font-family:Arial,sans-serif;max-width:480px;margin:auto;border:2px solid #D4AF37;border-radius:12px;padding:24px;background:#FFFDF7;"><h2 style="color:#6B0F1A;text-align:center;">NO1 WEDDING MATRIMONY</h2><p>Welcome! Your Email Verification Code for new registration is:</p><div style="font-size:32px;font-weight:bold;letter-spacing:6px;text-align:center;color:#6B0F1A;padding:16px;background:#F9EED2;border-radius:8px;margin:16px 0;">${otp}</div><p style="font-size:13px;color:#555;">Valid for 10 minutes. Do not share this code with anyone.</p></div>`
    });

    return res.json({ success: true, message: `Verification OTP sent to ${email}.` });
  } catch (err) {
    console.error('Customer Send OTP Error:', err);
    return res.status(500).json({ success: false, message: 'Failed to send verification OTP: ' + err.message });
  }
});

app.post('/api/customer/verify-otp', otpLimiter, async (req, res) => {
  try {
    const email = (req.body.email || '').toLowerCase().trim();
    const otp = (req.body.otp || '').toString().trim();
    if (!email || otp.length !== 6) {
      return res.status(400).json({ success: false, message: 'Enter a valid 6-digit OTP.' });
    }

    const otpRef = db.collection('email_otps').doc(email);
    const otpDoc = await otpRef.get();
    if (!otpDoc.exists) {
      return res.status(400).json({ success: false, message: 'No OTP requested for this Email ID.' });
    }

    const session = otpDoc.data();
    if (Date.now() > session.expiresAt) {
      await otpRef.delete();
      return res.status(400).json({ success: false, message: 'OTP expired. Please click Resend OTP.' });
    }
    if ((session.attempts || 0) >= 3) {
      await otpRef.delete();
      return res.status(429).json({ success: false, message: 'Maximum attempts exceeded. Request a new OTP.' });
    }

    if (hashOtp(otp, email) !== session.otpHash) {
      await otpRef.update({ attempts: FieldValue.increment(1) });
      return res.status(400).json({ success: false, message: `Invalid OTP. ${2 - (session.attempts || 0)} attempt(s) remaining.` });
    }

    await otpRef.update({ verified: true });
    return res.json({ success: true, message: 'Email verified successfully.' });
  } catch (err) {
    console.error('Customer Verify OTP Error:', err);
    return res.status(500).json({ success: false, message: 'OTP verification failed.' });
  }
});

// ================= EMPLOYEE LOGIN EMAIL OTP =================
app.post('/api/employee/send-otp', otpLimiter, async (req, res) => {
  try {
    const authHeader = req.headers.authorization || '';
    if (!authHeader.startsWith('Bearer ')) return res.status(401).json({ success: false, message: 'Missing authentication token.' });
    const decoded = await auth.verifyIdToken(authHeader.split('Bearer ')[1]);
    const email = (decoded.email || '').toLowerCase().trim();
    const empId = (req.body.employeeId || '').toUpperCase().trim();
    if (!empId || !email) return res.status(400).json({ success: false, message: 'Employee ID and Email are required.' });

    const empDoc = await db.collection('employees').doc(empId).get();
    if (!empDoc.exists) return res.status(404).json({ success: false, message: `Employee ID ${empId} not found. Contact Master Admin.` });

    const empData = empDoc.data();
    const regEmail = (empData.email || '').toLowerCase().trim();
    if (regEmail && regEmail !== email) return res.status(403).json({ success: false, message: `Email does not match Employee ID ${empId}.` });
    if ((empData.status || 'Active').toLowerCase() !== 'active') return res.status(403).json({ success: false, message: 'Employee account is deactivated.' });

    const otpRef = db.collection('employee_otp_sessions').doc(decoded.uid);
    const existingOtp = await otpRef.get();
    if (existingOtp.exists) {
      const lastSent = existingOtp.data().lastSentAt?.toMillis() || 0;
      if (Date.now() - lastSent < 45 * 1000) {
        const waitSec = Math.ceil((45 * 1000 - (Date.now() - lastSent)) / 1000);
        return res.status(429).json({ success: false, message: `Please wait ${waitSec}s before requesting a new OTP.` });
      }
    }

    const otp = crypto.randomInt(100000, 999999).toString();
    await otpRef.set({
      uid: decoded.uid,
      employeeId: empId,
      email,
      otpHash: hashOtp(otp, email),
      expiresAt: Date.now() + 5 * 60 * 1000,
      attempts: 0,
      lastSentAt: FieldValue.serverTimestamp()
    });

    await sendEmailViaBrevo({
      senderName: 'NO1 WEDDING MATRIMONY Security',
      toEmail: email,
      subject: `Employee Portal Login OTP (${empId}) - NO1 WEDDING MATRIMONY`,
      htmlContent: `<div style="font-family:Arial,sans-serif;max-width:480px;margin:auto;border:2px solid #D4AF37;border-radius:12px;padding:24px;background:#FFFDF7;"><h2 style="color:#6B0F1A;text-align:center;">NO1 WEDDING MATRIMONY</h2><p>Employee Portal 2-Step Verification Code for <b>${empId}</b>:</p><div style="font-size:32px;font-weight:bold;letter-spacing:6px;text-align:center;color:#6B0F1A;padding:16px;background:#F9EED2;border-radius:8px;margin:16px 0;">${otp}</div><p style="font-size:13px;color:#555;">Valid for 5 minutes. Max 3 attempts.</p></div>`
    });

    await db.collection('audit_logs').add({
      category: 'EmployeeLogin', action: 'Employee Login OTP Sent', module: 'Backend Auth',
      targetId: `${empId} (${email})`, performedBy: decoded.uid, timestamp: FieldValue.serverTimestamp()
    });
    return res.json({ success: true, message: `OTP sent to ${email}. Valid for 5 minutes.` });
  } catch (err) {
    console.error('Send Employee OTP Error:', err);
    return res.status(500).json({ success: false, message: 'Failed to send OTP: ' + err.message });
  }
});

app.post('/api/employee/verify-otp', otpLimiter, async (req, res) => {
  try {
    const authHeader = req.headers.authorization || '';
    if (!authHeader.startsWith('Bearer ')) return res.status(401).json({ success: false, message: 'Missing authentication token.' });
    const decoded = await auth.verifyIdToken(authHeader.split('Bearer ')[1]);
    const email = (decoded.email || '').toLowerCase().trim();
    const otp = (req.body.otp || '').toString().trim();
    if (otp.length !== 6) return res.status(400).json({ success: false, message: 'Enter a valid 6-digit OTP.' });

    const otpRef = db.collection('employee_otp_sessions').doc(decoded.uid);
    const otpDoc = await otpRef.get();
    if (!otpDoc.exists) return res.status(400).json({ success: false, message: 'No active OTP session found.' });

    const session = otpDoc.data();
    if (Date.now() > session.expiresAt) { await otpRef.delete(); return res.status(400).json({ success: false, message: 'OTP expired.' }); }
    if ((session.attempts || 0) >= 3) { await otpRef.delete(); return res.status(429).json({ success: false, message: 'Max 3 attempts exceeded.' }); }

    if (hashOtp(otp, email) !== session.otpHash) {
      await otpRef.update({ attempts: FieldValue.increment(1) });
      return res.status(400).json({ success: false, message: `Invalid OTP. ${2 - (session.attempts || 0)} attempt(s) left.` });
    }

    const empDoc = await db.collection('employees').doc(session.employeeId).get();
    const empData = empDoc.exists ? empDoc.data() : { employeeId: session.employeeId, email, name: 'Employee', role: 'Relationship Manager', status: 'Active' };
    await auth.setCustomUserClaims(decoded.uid, { role: 'employee', employeeId: session.employeeId });
    await otpRef.delete();

    await db.collection('audit_logs').add({
      category: 'EmployeeLogin', action: 'Employee Login OTP Verified', module: 'Backend Auth',
      targetId: `${session.employeeId} (${email})`, performedBy: decoded.uid, timestamp: FieldValue.serverTimestamp()
    });
    return res.json({ success: true, message: 'Employee OTP Verified.', employeeProfile: empData });
  } catch (err) {
    console.error('Verify Employee OTP Error:', err);
    return res.status(500).json({ success: false, message: 'OTP verification failed.' });
  }
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`NO1 Security Backend running on http://localhost:${PORT}`));
