import cors from "cors";
import dotenv from "dotenv";
import express from "express";
import { betterAuth } from "better-auth";
import { fromNodeHeaders } from "better-auth/node";
import { mongodbAdapter } from "@better-auth/mongo-adapter";
import { MongoClient, ObjectId } from "mongodb";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const localEnv = dotenv.config({
    path: resolve(dirname(fileURLToPath(import.meta.url)), ".env"),
}).parsed || {};
for (const key of ["MONGODB_URL", "BETTER_AUTH_SECRET", "BETTER_AUTH_URL", "FRONTEND_URL", "PORT"]) {
    if (!process.env[key] && localEnv[key]) process.env[key] = localEnv[key];
}

const app = express();
const port = Number(process.env.PORT) || 5000;
const frontendOrigins = (process.env.FRONTEND_URL || "http://localhost:3000")
    .split(",")
    .map((origin) => origin.trim())
    .filter(Boolean);

app.use(cors({ origin: frontendOrigins, credentials: true }));
app.use(express.json({ limit: "1mb" }));

const escapeRegex = (value) => value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

if (!process.env.MONGODB_URL) throw new Error("MONGODB_URL is not set");
if (!process.env.BETTER_AUTH_SECRET) {
    throw new Error("BETTER_AUTH_SECRET must match the frontend Better Auth secret");
}

const mongoClient = new MongoClient(process.env.MONGODB_URL);
await mongoClient.connect();

const db = mongoClient.db("doctor-tracker");
const appointmentsCollection = db.collection("appointments");
const usersCollection = db.collection("user");
const doctorPatientsCollection = db.collection("doctorPatients");
await Promise.all([
    usersCollection.createIndex({ role: 1, createdAt: -1 }),
    usersCollection.createIndex({ createdAt: -1 }),
    usersCollection.createIndex({ role: 1, specialization: 1, createdAt: -1 }),
    usersCollection.createIndex({ role: 1, condition: 1, createdAt: -1 }),
    appointmentsCollection.createIndex({ doctorId: 1, status: 1, date: 1 }),
    appointmentsCollection.createIndex({ status: 1, date: 1 }),
    appointmentsCollection.createIndex({ date: 1, time: 1 }),
    appointmentsCollection.createIndex({ status: 1, date: 1, time: 1 }),
    appointmentsCollection.createIndex({ status: 1, bookingStatus: 1 }),
    doctorPatientsCollection.createIndex({ doctorId: 1, patientId: 1 }, { unique: true }),
    doctorPatientsCollection.createIndex({ doctorId: 1, status: 1, patientId: 1 }),
    doctorPatientsCollection.createIndex({ patientId: 1, status: 1 }),
]);
await appointmentsCollection.updateMany(
    { status: "available", approvalStatus: { $exists: false } },
    { $set: { approvalStatus: "pending", updatedAt: new Date() } },
);


const auth = betterAuth({
    baseURL: process.env.BETTER_AUTH_URL || "http://localhost:3000",
    secret: process.env.BETTER_AUTH_SECRET,
    database: mongodbAdapter(db, { client: mongoClient }),
    user: {
        additionalFields: {
            role: { type: "string", required: false, input: true, returned: true },
            phone: { type: "string", required: false, input: true, returned: true },
            specialization: { type: "string", required: false, input: true, returned: true },
            hospital: { type: "string", required: false, input: true, returned: true },
            condition: { type: "string", required: false, input: true, returned: true },
        },
    },
});

const requireDoctor = async (req, res, next) => {
    const session = await auth.api.getSession({
        headers: fromNodeHeaders(req.headers),
    });
    if (!session) return res.status(401).json({ error: "Sign in to add an appointment." });
    if (session.user.role !== "doctor") {
        return res.status(403).json({ error: "Only doctor accounts can publish appointment times." });
    }
    req.doctorUser = session.user;
    return next();
};

const requirePatient = async (req, res, next) => {
    const session = await auth.api.getSession({
        headers: fromNodeHeaders(req.headers),
    });
    if (!session) return res.status(401).json({ error: "Sign in to view or book appointments." });
    if (session.user.role !== "patient") {
        return res.status(403).json({ error: "Only patient accounts can book appointments." });
    }
    req.patientUser = session.user;
    return next();
};

const requireAdmin = async (req, res, next) => {
    const session = await auth.api.getSession({ headers: fromNodeHeaders(req.headers) });
    if (!session) return res.status(401).json({ error: "Sign in with an administrator account." });
    const adminEmails = (process.env.ADMIN_EMAILS || "").split(",").map((email) => email.trim().toLowerCase()).filter(Boolean);
    if (session.user.role !== "admin" && !adminEmails.includes(String(session.user.email).toLowerCase())) {
        return res.status(403).json({ error: "Administrator access is required." });
    }
    req.adminUser = session.user;
    return next();
};

app.get("/", (_req, res) => {
    res.json({ name: "Doctor Tracker API", status: "ok" });
});

app.get("/api/admin/overview", requireAdmin, async (_req, res) => {
    const [totalUsers, totalDoctors, totalPatients, pendingListings, pendingBookings] = await Promise.all([
        usersCollection.countDocuments({}),
        usersCollection.countDocuments({ role: "doctor" }),
        usersCollection.countDocuments({ role: "patient" }),
        appointmentsCollection.countDocuments({ status: "available", approvalStatus: "pending" }),
        appointmentsCollection.countDocuments({ status: "booked", $or: [{ bookingStatus: "pending" }, { bookingStatus: { $exists: false } }] }),
    ]);
    return res.json({ summary: { totalUsers, totalDoctors, totalPatients, pendingListings, pendingBookings } });
});

app.get("/api/admin/users", requireAdmin, async (req, res) => {
    const page = Math.max(1, Number.parseInt(req.query.page, 10) || 1);
    const limit = Math.min(50, Math.max(1, Number.parseInt(req.query.limit, 10) || 10));
    const query = {};
    const role = typeof req.query.role === "string" ? req.query.role : "all";
    const search = typeof req.query.search === "string" ? req.query.search.trim().slice(0, 100) : "";
    if (["doctor", "patient"].includes(role)) query.role = role;
    const adminEmails = (process.env.ADMIN_EMAILS || "").split(",").map((email) => email.trim().toLowerCase()).filter(Boolean);
    if (role === "admin") query.$or = [{ role: "admin" }, { email: { $in: adminEmails } }];
    if (search) {
        const expression = new RegExp(escapeRegex(search), "i");
        const searchQuery = { $or: [{ name: expression }, { email: expression }, { role: expression }] };
        if (query.$or) query.$and = [query.$or, searchQuery];
        else Object.assign(query, searchQuery);
    }
    const [total, users] = await Promise.all([
        usersCollection.countDocuments(query),
        usersCollection.find(query).project({ name: 1, email: 1, role: 1, emailVerified: 1, createdAt: 1 }).sort({ createdAt: -1 }).skip((page - 1) * limit).limit(limit).toArray(),
    ]);
    return res.json({ users: users.map(({ _id, ...user }) => ({ ...user, role: adminEmails.includes(String(user.email).toLowerCase()) ? "admin" : (user.role || "patient"), id: String(_id), protected: adminEmails.includes(String(user.email).toLowerCase()) || String(_id) === String(req.adminUser.id) })), page, limit, total, totalPages: Math.ceil(total / limit) });
});

app.get("/api/admin/appointments", requireAdmin, async (req, res) => {
    const page = Math.max(1, Number.parseInt(req.query.page, 10) || 1);
    const limit = Math.min(50, Math.max(1, Number.parseInt(req.query.limit, 10) || 10));
    const query = {};
    const review = typeof req.query.review === "string" ? req.query.review : "all";
    if (review === "open") query.status = "available";
    else if (review === "pending") query.$or = [{ status: "available", approvalStatus: "pending" }, { status: "booked", $or: [{ bookingStatus: "pending" }, { bookingStatus: { $exists: false } }] }];
    else if (review === "approved") query.$or = [{ status: "available", approvalStatus: "approved" }, { status: "booked", bookingStatus: "approved" }];
    else if (review === "rejected") query.$or = [{ status: "available", approvalStatus: "rejected" }, { status: "booked", bookingStatus: "rejected" }];
    const search = typeof req.query.search === "string" ? req.query.search.trim().slice(0, 100) : "";
    if (search) {
        const expression = new RegExp(escapeRegex(search), "i");
        query.$and = [...(query.$and || []), { $or: [{ doctorName: expression }, { patientName: expression }, { patientEmail: expression }, { reason: expression }] }];
    }
    const from = typeof req.query.from === "string" ? req.query.from : "";
    const to = typeof req.query.to === "string" ? req.query.to : "";
    if (from && !/^\d{4}-\d{2}-\d{2}$/.test(from)) return res.status(400).json({ error: "Provide a valid start date." });
    if (to && !/^\d{4}-\d{2}-\d{2}$/.test(to)) return res.status(400).json({ error: "Provide a valid end date." });
    if (from || to) {
        query.date = {};
        if (from) query.date.$gte = from;
        if (to) query.date.$lte = to;
    }
    const [total, appointments] = await Promise.all([
        appointmentsCollection.countDocuments(query),
        appointmentsCollection.find(query).sort({ date: 1, time: 1 }).skip((page - 1) * limit).limit(limit).toArray(),
    ]);
    return res.json({ appointments: appointments.map(({ _id, doctorEmail: _doctorEmail, patientId: _patientId, patientEmail: _patientEmail, reviewedByDoctorId: _reviewedByDoctorId, ...appointment }) => ({ ...appointment, id: String(_id) })), page, limit, total, totalPages: Math.ceil(total / limit) });
});

app.get("/api/admin/analytics", requireAdmin, async (_req, res) => {
    const now = new Date();
    const firstMonth = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - 5, 1));
    const nextMonth = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + 1, 1));
    const fromDate = firstMonth.toISOString().slice(0, 10);
    const toDate = nextMonth.toISOString().slice(0, 10);
    const monthKeys = Array.from({ length: 6 }, (_, index) => {
        const date = new Date(Date.UTC(firstMonth.getUTCFullYear(), firstMonth.getUTCMonth() + index, 1));
        return date.toISOString().slice(0, 7);
    });
    const [totalDoctors, totalPatients, pendingListings, pendingBookings, monthlyUsers, monthlyAppointments, doctorRecords, bookedPatients, links] = await Promise.all([
        usersCollection.countDocuments({ role: "doctor" }),
        usersCollection.countDocuments({ role: "patient" }),
        appointmentsCollection.countDocuments({ status: "available", approvalStatus: "pending" }),
        appointmentsCollection.countDocuments({ status: "booked", $or: [{ bookingStatus: "pending" }, { bookingStatus: { $exists: false } }] }),
        usersCollection.aggregate([
            { $match: { role: { $in: ["doctor", "patient"] }, createdAt: { $gte: firstMonth, $lt: nextMonth } } },
            { $group: { _id: { month: { $dateToString: { format: "%Y-%m", date: "$createdAt", timezone: "UTC" } }, role: "$role" }, count: { $sum: 1 } } },
        ]).toArray(),
        appointmentsCollection.aggregate([
            { $match: { status: "booked", date: { $gte: fromDate, $lt: toDate } } },
            { $group: { _id: { $substrBytes: ["$date", 0, 7] }, count: { $sum: 1 } } },
        ]).toArray(),
        usersCollection.find({ role: "doctor" }).project({ name: 1 }).toArray(),
        appointmentsCollection.aggregate([
            { $match: { status: "booked", patientId: { $type: "string" } } },
            { $group: { _id: "$doctorId", patientIds: { $addToSet: "$patientId" } } },
        ]).toArray(),
        doctorPatientsCollection.find({}).project({ doctorId: 1, patientId: 1, status: 1 }).toArray(),
    ]);
    const monthMap = new Map(monthKeys.map((month) => [month, { month, doctors: 0, patients: 0, appointments: 0 }]));
    for (const record of monthlyUsers) {
        const row = monthMap.get(record._id.month);
        if (row && record._id.role === "doctor") row.doctors = record.count;
        if (row && record._id.role === "patient") row.patients = record.count;
    }
    for (const record of monthlyAppointments) {
        const row = monthMap.get(record._id);
        if (row) row.appointments = record.count;
    }
    const patientsByDoctor = new Map();
    for (const record of doctorRecords) patientsByDoctor.set(String(record._id), { doctorId: String(record._id), doctorName: record.name, patientIds: new Set() });
    for (const record of bookedPatients) {
        const doctor = patientsByDoctor.get(record._id);
        if (doctor) for (const patientId of record.patientIds) doctor.patientIds.add(patientId);
    }
    const removed = new Map();
    for (const link of links) {
        if (link.status === "removed") {
            if (!removed.has(link.doctorId)) removed.set(link.doctorId, new Set());
            removed.get(link.doctorId).add(link.patientId);
        } else if (link.status === "active") {
            const doctor = patientsByDoctor.get(link.doctorId);
            if (doctor) doctor.patientIds.add(link.patientId);
        }
    }
    const byDoctor = [...patientsByDoctor.values()].map((doctor) => {
        const excluded = removed.get(doctor.doctorId) || new Set();
        return { doctorId: doctor.doctorId, doctorName: doctor.doctorName, totalPatients: [...doctor.patientIds].filter((id) => !excluded.has(id)).length };
    }).sort((a, b) => b.totalPatients - a.totalPatients || a.doctorName.localeCompare(b.doctorName));
    return res.json({
        summary: { totalDoctors, totalPatients, pendingListings, pendingBookings },
        monthly: [...monthMap.values()],
        patientsByDoctor: byDoctor,
    });
});

app.get("/api/admin/doctors", requireAdmin, async (req, res) => {
    const page = Math.max(1, Number.parseInt(req.query.page, 10) || 1);
    const limit = Math.min(50, Math.max(1, Number.parseInt(req.query.limit, 10) || 10));
    const query = { role: "doctor" };
    const search = typeof req.query.search === "string" ? req.query.search.trim().slice(0, 100) : "";
    const specialization = typeof req.query.specialization === "string" ? req.query.specialization.trim().slice(0, 100) : "";
    const from = typeof req.query.from === "string" ? new Date(`${req.query.from}T00:00:00.000Z`) : null;
    const to = typeof req.query.to === "string" ? new Date(`${req.query.to}T00:00:00.000Z`) : null;
    if (from && Number.isNaN(from.getTime())) return res.status(400).json({ error: "Provide a valid start date." });
    if (to && Number.isNaN(to.getTime())) return res.status(400).json({ error: "Provide a valid end date." });
    if (from || to) {
        query.createdAt = {};
        if (from) query.createdAt.$gte = from;
        if (to) { to.setUTCDate(to.getUTCDate() + 1); query.createdAt.$lt = to; }
    }
    if (specialization) query.specialization = specialization;
    if (search) {
        const expression = new RegExp(escapeRegex(search), "i");
        query.$or = [{ name: expression }, { email: expression }, { specialization: expression }, { hospital: expression }, { phone: expression }];
    }
    const [total, doctors] = await Promise.all([
        usersCollection.countDocuments(query),
        usersCollection.find(query).project({ name: 1, email: 1, phone: 1, specialization: 1, hospital: 1, createdAt: 1, emailVerified: 1 }).sort({ createdAt: -1 }).skip((page - 1) * limit).limit(limit).toArray(),
    ]);
    return res.json({ doctors: doctors.map(({ _id, ...doctor }) => ({ ...doctor, role: "doctor", id: String(_id) })), page, limit, total, totalPages: Math.ceil(total / limit) });
});

app.post("/api/admin/doctors", requireAdmin, async (req, res) => {
    const { name, email, password, phone, specialization, hospital } = req.body || {};
    if (typeof name !== "string" || !name.trim() || name.trim().length > 100) return res.status(400).json({ error: "Enter a doctor name up to 100 characters." });
    if (typeof email !== "string" || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) return res.status(400).json({ error: "Enter a valid email address." });
    if (typeof password !== "string" || password.length < 8) return res.status(400).json({ error: "Password must contain at least 8 characters." });
    if (typeof phone !== "string" || !phone.trim() || phone.trim().length > 40) return res.status(400).json({ error: "Enter a phone number up to 40 characters." });
    if (typeof specialization !== "string" || !specialization.trim() || specialization.trim().length > 100) return res.status(400).json({ error: "Enter a specialization up to 100 characters." });
    if (typeof hospital !== "string" || !hospital.trim() || hospital.trim().length > 150) return res.status(400).json({ error: "Enter a hospital name up to 150 characters." });
    try {
        const result = await auth.api.signUpEmail({
            body: { name: name.trim(), email: email.trim().toLowerCase(), password, role: "doctor", phone: phone.trim(), specialization: specialization.trim(), hospital: hospital.trim() },
            headers: fromNodeHeaders(req.headers),
        });
        const doctor = result.user;
        return res.status(201).json({ doctor: { id: String(doctor.id), name: doctor.name, email: doctor.email, phone: doctor.phone, specialization: doctor.specialization, hospital: doctor.hospital, role: "doctor", createdAt: doctor.createdAt } });
    } catch (error) {
        const message = error instanceof Error ? error.message : "Could not create this doctor account.";
        return res.status(409).json({ error: /already|exist/i.test(message) ? "An account with that email already exists." : message });
    }
});

app.patch("/api/admin/doctors/:doctorId", requireAdmin, async (req, res) => {
    const { doctorId } = req.params;
    const { name, email, phone, specialization, hospital } = req.body || {};
    if (!ObjectId.isValid(doctorId)) return res.status(400).json({ error: "Provide a valid doctor ID." });
    if (typeof name !== "string" || !name.trim() || name.trim().length > 100) return res.status(400).json({ error: "Enter a doctor name up to 100 characters." });
    if (typeof email !== "string" || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) return res.status(400).json({ error: "Enter a valid email address." });
    if (typeof phone !== "string" || !phone.trim() || phone.trim().length > 40) return res.status(400).json({ error: "Enter a phone number up to 40 characters." });
    if (typeof specialization !== "string" || !specialization.trim() || specialization.trim().length > 100) return res.status(400).json({ error: "Enter a specialization up to 100 characters." });
    if (typeof hospital !== "string" || !hospital.trim() || hospital.trim().length > 150) return res.status(400).json({ error: "Enter a hospital name up to 150 characters." });
    const doctor = await usersCollection.findOne({ _id: new ObjectId(doctorId), role: "doctor" });
    if (!doctor) return res.status(404).json({ error: "Doctor account not found." });
    const normalizedEmail = email.trim().toLowerCase();
    const duplicate = await usersCollection.findOne({ email: normalizedEmail, _id: { $ne: doctor._id } });
    if (duplicate) return res.status(409).json({ error: "An account with that email already exists." });
    const data = { name: name.trim(), email: normalizedEmail, phone: phone.trim(), specialization: specialization.trim(), hospital: hospital.trim(), updatedAt: new Date() };
    const emailChanged = normalizedEmail !== String(doctor.email).toLowerCase();
    try { await usersCollection.updateOne({ _id: doctor._id }, { $set: { ...data, ...(emailChanged ? { emailVerified: false } : {}) } }); }
    catch (error) { if (error?.code === 11000) return res.status(409).json({ error: "An account with that email already exists." }); throw error; }
    await appointmentsCollection.updateMany({ doctorId }, { $set: { doctorName: data.name, doctorEmail: data.email } });
    return res.json({ doctor: { id: doctorId, ...data, emailVerified: emailChanged ? false : doctor.emailVerified } });
});

app.get("/api/admin/doctors/:doctorId/patients", requireAdmin, async (req, res) => {
    const { doctorId } = req.params;
    if (!ObjectId.isValid(doctorId)) return res.status(400).json({ error: "Provide a valid doctor ID." });
    const doctor = await usersCollection.findOne({ _id: new ObjectId(doctorId), role: "doctor" }).project({ _id: 1 });
    if (!doctor) return res.status(404).json({ error: "Doctor account not found." });
    const [links, bookedPatients] = await Promise.all([
        doctorPatientsCollection.find({ doctorId }).toArray(),
        appointmentsCollection.distinct("patientId", { doctorId, status: "booked" }),
    ]);
    const removedIds = new Set(links.filter((link) => link.status === "removed").map((link) => link.patientId));
    const patientIds = new Set([...links.filter((link) => link.status === "active").map((link) => link.patientId), ...bookedPatients].filter((id) => id && !removedIds.has(id)));
    const ids = [...patientIds].filter(ObjectId.isValid).map((id) => new ObjectId(id));
    const patients = ids.length ? await usersCollection.find({ _id: { $in: ids }, role: "patient" }).project({ name: 1, email: 1, createdAt: 1 }).sort({ name: 1 }).toArray() : [];
    return res.json({ patients: patients.map(({ _id, ...patient }) => ({ ...patient, id: String(_id) })), total: patients.length });
});

app.post("/api/admin/doctors/:doctorId/patients", requireAdmin, async (req, res) => {
    const { doctorId } = req.params;
    const { patientId } = req.body || {};
    if (!ObjectId.isValid(doctorId) || !ObjectId.isValid(patientId)) return res.status(400).json({ error: "Provide valid doctor and patient IDs." });
    const [doctor, patient] = await Promise.all([
        usersCollection.findOne({ _id: new ObjectId(doctorId), role: "doctor" }),
        usersCollection.findOne({ _id: new ObjectId(patientId), role: "patient" }),
    ]);
    if (!doctor) return res.status(404).json({ error: "Doctor account not found." });
    if (!patient) return res.status(404).json({ error: "Patient account not found." });
    await doctorPatientsCollection.updateOne({ doctorId, patientId }, { $set: { status: "active", addedByAdminId: String(req.adminUser.id), updatedAt: new Date() }, $setOnInsert: { createdAt: new Date() } }, { upsert: true });
    return res.status(201).json({ success: true });
});

app.delete("/api/admin/doctors/:doctorId/patients/:patientId", requireAdmin, async (req, res) => {
    const { doctorId, patientId } = req.params;
    if (!ObjectId.isValid(doctorId) || !ObjectId.isValid(patientId)) return res.status(400).json({ error: "Provide valid doctor and patient IDs." });
    await doctorPatientsCollection.updateOne({ doctorId, patientId }, { $set: { status: "removed", removedByAdminId: String(req.adminUser.id), updatedAt: new Date() }, $setOnInsert: { createdAt: new Date() } }, { upsert: true });
    return res.json({ success: true });
});

app.get("/api/admin/patients", requireAdmin, async (req, res) => {
    const page = Math.max(1, Number.parseInt(req.query.page, 10) || 1);
    const limit = Math.min(50, Math.max(1, Number.parseInt(req.query.limit, 10) || 10));
    const query = { role: "patient" };
    const search = typeof req.query.search === "string" ? req.query.search.trim().slice(0, 100) : "";
    const condition = typeof req.query.condition === "string" ? req.query.condition.trim().slice(0, 160) : "";
    const from = typeof req.query.from === "string" ? new Date(`${req.query.from}T00:00:00.000Z`) : null;
    const to = typeof req.query.to === "string" ? new Date(`${req.query.to}T00:00:00.000Z`) : null;
    if (from && Number.isNaN(from.getTime())) return res.status(400).json({ error: "Provide a valid start date." });
    if (to && Number.isNaN(to.getTime())) return res.status(400).json({ error: "Provide a valid end date." });
    if (from || to) {
        query.createdAt = {};
        if (from) query.createdAt.$gte = from;
        if (to) { to.setUTCDate(to.getUTCDate() + 1); query.createdAt.$lt = to; }
    }
    if (condition) query.condition = new RegExp(escapeRegex(condition), "i");
    if (search) {
        const expression = new RegExp(escapeRegex(search), "i");
        query.$or = [{ name: expression }, { email: expression }, { phone: expression }, { condition: expression }];
    }
    const [total, patients] = await Promise.all([
        usersCollection.countDocuments(query),
        usersCollection.find(query).project({ name: 1, email: 1, phone: 1, condition: 1, createdAt: 1, emailVerified: 1 }).sort({ createdAt: -1 }).skip((page - 1) * limit).limit(limit).toArray(),
    ]);
    return res.json({ patients: patients.map(({ _id, ...patient }) => ({ ...patient, role: "patient", id: String(_id) })), page, limit, total, totalPages: Math.ceil(total / limit) });
});

app.post("/api/admin/patients", requireAdmin, async (req, res) => {
    const { name, email, password, phone = "", condition = "", doctorId = "" } = req.body || {};
    if (typeof name !== "string" || !name.trim() || name.trim().length > 100) return res.status(400).json({ error: "Enter a patient name up to 100 characters." });
    if (typeof email !== "string" || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) return res.status(400).json({ error: "Enter a valid email address." });
    if (typeof password !== "string" || password.length < 8) return res.status(400).json({ error: "Password must contain at least 8 characters." });
    if (typeof phone !== "string" || phone.trim().length > 40) return res.status(400).json({ error: "Phone number must be 40 characters or fewer." });
    if (typeof condition !== "string" || condition.trim().length > 500) return res.status(400).json({ error: "Condition must be 500 characters or fewer." });
    let doctor = null;
    if (doctorId) {
        if (!ObjectId.isValid(doctorId)) return res.status(400).json({ error: "Choose a valid doctor." });
        doctor = await usersCollection.findOne({ _id: new ObjectId(doctorId), role: "doctor" });
        if (!doctor) return res.status(404).json({ error: "Doctor account not found." });
    }
    try {
        const result = await auth.api.signUpEmail({
            body: { name: name.trim(), email: email.trim().toLowerCase(), password, role: "patient", phone: phone.trim(), condition: condition.trim() },
            headers: fromNodeHeaders(req.headers),
        });
        const patient = result.user;
        if (doctor) {
            await doctorPatientsCollection.updateOne({ doctorId: String(doctor._id), patientId: String(patient.id) }, { $set: { status: "active", addedByAdminId: String(req.adminUser.id), updatedAt: new Date() }, $setOnInsert: { createdAt: new Date() } }, { upsert: true });
        }
        return res.status(201).json({ patient: { id: String(patient.id), name: patient.name, email: patient.email, phone: patient.phone, condition: patient.condition, role: "patient", createdAt: patient.createdAt }, assignedDoctor: doctor ? { id: String(doctor._id), name: doctor.name } : null });
    } catch (error) {
        const message = error instanceof Error ? error.message : "Could not create this patient account.";
        return res.status(409).json({ error: /already|exist/i.test(message) ? "An account with that email already exists." : message });
    }
});

app.patch("/api/admin/patients/:patientId", requireAdmin, async (req, res) => {
    const { patientId } = req.params;
    const { name, email, phone = "", condition = "" } = req.body || {};
    if (!ObjectId.isValid(patientId)) return res.status(400).json({ error: "Provide a valid patient ID." });
    if (typeof name !== "string" || !name.trim() || name.trim().length > 100) return res.status(400).json({ error: "Enter a patient name up to 100 characters." });
    if (typeof email !== "string" || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) return res.status(400).json({ error: "Enter a valid email address." });
    if (typeof phone !== "string" || phone.trim().length > 40) return res.status(400).json({ error: "Phone number must be 40 characters or fewer." });
    if (typeof condition !== "string" || condition.trim().length > 500) return res.status(400).json({ error: "Condition must be 500 characters or fewer." });
    const patient = await usersCollection.findOne({ _id: new ObjectId(patientId), role: "patient" });
    if (!patient) return res.status(404).json({ error: "Patient account not found." });
    const normalizedEmail = email.trim().toLowerCase();
    if (await usersCollection.findOne({ email: normalizedEmail, _id: { $ne: patient._id } })) return res.status(409).json({ error: "An account with that email already exists." });
    const emailChanged = normalizedEmail !== String(patient.email).toLowerCase();
    const data = { name: name.trim(), email: normalizedEmail, phone: phone.trim(), condition: condition.trim(), updatedAt: new Date(), ...(emailChanged ? { emailVerified: false } : {}) };
    try { await usersCollection.updateOne({ _id: patient._id }, { $set: data }); }
    catch (error) { if (error?.code === 11000) return res.status(409).json({ error: "An account with that email already exists." }); throw error; }
    await appointmentsCollection.updateMany({ patientId }, { $set: { patientName: data.name, patientEmail: data.email, patientPhone: data.phone } });
    return res.json({ patient: { id: patientId, ...data, emailVerified: emailChanged ? false : patient.emailVerified } });
});

app.post("/api/admin/users", requireAdmin, async (req, res) => {
    const { name, email, password, role } = req.body || {};
    if (typeof name !== "string" || !name.trim() || name.trim().length > 100) return res.status(400).json({ error: "Enter a name up to 100 characters." });
    if (typeof email !== "string" || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) return res.status(400).json({ error: "Enter a valid email address." });
    if (typeof password !== "string" || password.length < 8) return res.status(400).json({ error: "Password must contain at least 8 characters." });
    if (!["doctor", "patient", "admin"].includes(role)) return res.status(400).json({ error: "Choose a patient, doctor, or admin role." });
    try {
        const result = await auth.api.signUpEmail({
            body: { name: name.trim(), email: email.trim().toLowerCase(), password, role },
            headers: fromNodeHeaders(req.headers),
        });
        const created = result.user;
        return res.status(201).json({ user: { id: String(created.id), name: created.name, email: created.email, role: created.role, emailVerified: created.emailVerified, createdAt: created.createdAt } });
    } catch (error) {
        const message = error instanceof Error ? error.message : "Could not create this account.";
        return res.status(409).json({ error: /already|exist/i.test(message) ? "An account with that email already exists." : message });
    }
});

app.patch("/api/admin/users/:userId/role", requireAdmin, async (req, res) => {
    const { userId } = req.params;
    const { role } = req.body || {};
    if (!ObjectId.isValid(userId)) return res.status(400).json({ error: "Provide a valid user ID." });
    if (!["doctor", "patient", "admin"].includes(role)) return res.status(400).json({ error: "Role must be patient, doctor, or admin." });
    const user = await usersCollection.findOne({ _id: new ObjectId(userId) });
    if (!user) return res.status(404).json({ error: "User account not found." });
    const adminEmails = (process.env.ADMIN_EMAILS || "").split(",").map((email) => email.trim().toLowerCase()).filter(Boolean);
    if (String(user._id) === String(req.adminUser.id) || adminEmails.includes(String(user.email).toLowerCase())) return res.status(409).json({ error: "This protected administrator account cannot be changed here." });
    await usersCollection.updateOne({ _id: user._id }, { $set: { role, updatedAt: new Date() } });
    return res.json({ user: { id: String(user._id), name: user.name, email: user.email, role, emailVerified: user.emailVerified, createdAt: user.createdAt } });
});

app.patch("/api/admin/users/:userId", requireAdmin, async (req, res) => {
    const { userId } = req.params;
    const { name, email, role } = req.body || {};
    if (!ObjectId.isValid(userId)) return res.status(400).json({ error: "Provide a valid user ID." });
    if (typeof name !== "string" || !name.trim() || name.trim().length > 100) return res.status(400).json({ error: "Enter a name up to 100 characters." });
    if (typeof email !== "string" || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) return res.status(400).json({ error: "Enter a valid email address." });
    if (!["doctor", "patient", "admin"].includes(role)) return res.status(400).json({ error: "Role must be patient, doctor, or admin." });
    const user = await usersCollection.findOne({ _id: new ObjectId(userId) });
    if (!user) return res.status(404).json({ error: "User account not found." });
    const adminEmails = (process.env.ADMIN_EMAILS || "").split(",").map((value) => value.trim().toLowerCase()).filter(Boolean);
    if (String(user._id) === String(req.adminUser.id) || adminEmails.includes(String(user.email).toLowerCase())) return res.status(409).json({ error: "This protected administrator account cannot be changed here." });
    const normalizedEmail = email.trim().toLowerCase();
    const duplicate = await usersCollection.findOne({ email: normalizedEmail, _id: { $ne: user._id } });
    if (duplicate) return res.status(409).json({ error: "An account with that email already exists." });
    const emailChanged = normalizedEmail !== String(user.email).toLowerCase();
    try {
        await usersCollection.updateOne({ _id: user._id }, { $set: { name: name.trim(), email: normalizedEmail, role, ...(emailChanged ? { emailVerified: false } : {}), updatedAt: new Date() } });
    } catch (error) {
        if (error?.code === 11000) return res.status(409).json({ error: "An account with that email already exists." });
        throw error;
    }
    const id = String(user._id);
    await Promise.all([
        appointmentsCollection.updateMany({ doctorId: id }, { $set: { doctorName: name.trim(), doctorEmail: normalizedEmail } }),
        appointmentsCollection.updateMany({ patientId: id }, { $set: { patientName: name.trim(), patientEmail: normalizedEmail } }),
    ]);
    return res.json({ user: { id, name: name.trim(), email: normalizedEmail, role, emailVerified: emailChanged ? false : user.emailVerified, createdAt: user.createdAt } });
});

app.delete("/api/admin/users/:userId", requireAdmin, async (req, res) => {
    const { userId } = req.params;
    if (!ObjectId.isValid(userId)) return res.status(400).json({ error: "Provide a valid user ID." });
    const user = await usersCollection.findOne({ _id: new ObjectId(userId) });
    if (!user) return res.status(404).json({ error: "User account not found." });
    const adminEmails = (process.env.ADMIN_EMAILS || "").split(",").map((email) => email.trim().toLowerCase()).filter(Boolean);
    if (String(user._id) === String(req.adminUser.id) || adminEmails.includes(String(user.email).toLowerCase())) return res.status(409).json({ error: "This protected administrator account cannot be deleted here." });
    const id = String(user._id);
    await Promise.all([
        appointmentsCollection.deleteMany({ doctorId: id }),
        appointmentsCollection.updateMany({ patientId: id, status: "booked" }, { $set: { status: "available", updatedAt: new Date() }, $unset: { patientId: "", patientName: "", patientEmail: "", patientPhone: "", reason: "", notes: "", bookingStatus: "", bookingCode: "", reviewedAt: "", reviewedByDoctorId: "" } }),
        doctorPatientsCollection.deleteMany({ doctorId: id }),
        doctorPatientsCollection.updateMany({ patientId: id }, { $set: { status: "removed", updatedAt: new Date() } }),
        db.collection("session").deleteMany({ userId: id }),
        db.collection("account").deleteMany({ userId: id }),
    ]);
    await usersCollection.deleteOne({ _id: user._id });
    return res.json({ success: true });
});

app.patch("/api/admin/appointments/:appointmentId/decision", requireAdmin, async (req, res) => {
    const { appointmentId } = req.params;
    const { decision } = req.body || {};
    if (!ObjectId.isValid(appointmentId)) return res.status(400).json({ error: "Provide a valid appointment ID." });
    if (!["approved", "rejected"].includes(decision)) return res.status(400).json({ error: "Decision must be approved or rejected." });
    const existing = await appointmentsCollection.findOne({ _id: new ObjectId(appointmentId) });
    if (!existing) return res.status(404).json({ error: "Appointment not found." });
    const update = existing.status === "available"
        ? { $set: { approvalStatus: decision, reviewedByAdminId: String(req.adminUser.id), reviewedAt: new Date(), updatedAt: new Date() } }
        : existing.status === "booked" && (!existing.bookingStatus || existing.bookingStatus === "pending")
            ? { $set: { bookingStatus: decision, reviewedByAdminId: String(req.adminUser.id), reviewedAt: new Date(), updatedAt: new Date() } }
            : null;
    if (!update) return res.status(409).json({ error: "This appointment has already been reviewed." });
    const result = await appointmentsCollection.updateOne({ _id: new ObjectId(appointmentId) }, update);
    if (!result.modifiedCount) return res.status(409).json({ error: "This appointment has already been reviewed." });
    const { _id, doctorEmail: _doctorEmail, patientId: _patientId, patientEmail: _patientEmail, ...appointment } = await appointmentsCollection.findOne({ _id: new ObjectId(appointmentId) });
    return res.json({ appointment: { ...appointment, id: String(_id) } });
});

app.delete("/api/admin/appointments/:appointmentId", requireAdmin, async (req, res) => {
    if (!ObjectId.isValid(req.params.appointmentId)) return res.status(400).json({ error: "Provide a valid appointment ID." });
    const result = await appointmentsCollection.deleteOne({ _id: new ObjectId(req.params.appointmentId) });
    if (!result.deletedCount) return res.status(404).json({ error: "Appointment not found." });
    return res.json({ success: true });
});

app.get("/api/patient/dashboard", requirePatient, async (req, res) => {
    const appointments = await appointmentsCollection
        .find({ patientId: String(req.patientUser.id), status: "booked" })
        .project({ patientId: 0, patientEmail: 0, doctorEmail: 0, reviewedByDoctorId: 0 })
        .sort({ date: 1, time: 1 })
        .toArray();

    const doctor = appointments.find((appointment) => appointment.doctorName);
    return res.json({
        appointments: appointments.map(({ _id, ...appointment }) => ({
            ...appointment,
            id: String(_id),
        })),
        prescriptions: [],
        records: [],
        condition: null,
        doctor: doctor ? { name: doctor.doctorName } : null,
    });
});

app.get("/api/patient/appointments/available", async (_req, res) => {
    const appointments = await appointmentsCollection
        .find({ status: "available", approvalStatus: "approved" })
        .project({ doctorEmail: 0, patientEmail: 0 })
        .sort({ date: 1, time: 1 })
        .toArray();

    return res.json({
        appointments: appointments.map(({ _id, ...appointment }) => ({
            ...appointment,
            id: String(_id),
        })),
    });
});

app.post("/api/patient/appointments/:appointmentId/book", requirePatient, async (req, res) => {
    if (!ObjectId.isValid(req.params.appointmentId)) {
        return res.status(400).json({ error: "Provide a valid appointment ID." });
    }

    const { reason, phone = "", notes = "" } = req.body || {};
    if (typeof reason !== "string" || !reason.trim() || reason.trim().length > 160) {
        return res.status(400).json({ error: "Provide a reason for your appointment (up to 160 characters)." });
    }
    if (typeof phone !== "string" || phone.trim().length > 40) {
        return res.status(400).json({ error: "Phone number must be 40 characters or fewer." });
    }
    if (typeof notes !== "string" || notes.trim().length > 1000) {
        return res.status(400).json({ error: "Appointment notes must be 1,000 characters or fewer." });
    }

    const appointmentId = new ObjectId(req.params.appointmentId);
    const result = await appointmentsCollection.updateOne(
        { _id: appointmentId, status: "available", approvalStatus: "approved" },
        {
            $set: {
                status: "booked",
                bookingCode: `DT-${appointmentId.toString().toUpperCase()}`,
                patientId: String(req.patientUser.id),
                patientName: req.patientUser.name,
                patientEmail: req.patientUser.email,
                patientPhone: phone.trim(),
                reason: reason.trim(),
                notes: notes.trim(),
                bookingStatus: "pending",
                updatedAt: new Date(),
            },
        },
    );

    if (!result.modifiedCount) {
        return res.status(409).json({ error: "This appointment is no longer available." });
    }

    const appointment = await appointmentsCollection.findOne({ _id: appointmentId });
    const { _id, ...appointmentData } = appointment;
    return res.json({ appointment: { ...appointmentData, id: String(_id) } });
});

app.get("/api/patient/appointments/mine", requirePatient, async (req, res) => {
    const appointments = await appointmentsCollection
        .find({ patientId: String(req.patientUser.id), status: "booked" })
        .project({ patientId: 0, patientEmail: 0, doctorEmail: 0, reviewedByDoctorId: 0 })
        .sort({ date: 1, time: 1 })
        .toArray();

    return res.json({
        appointments: appointments.map(({ _id, ...appointment }) => ({
            ...appointment,
            id: String(_id),
        })),
    });
});

app.patch("/api/patient/appointments/:appointmentId", requirePatient, async (req, res) => {
    if (!ObjectId.isValid(req.params.appointmentId)) {
        return res.status(400).json({ error: "Provide a valid appointment ID." });
    }

    const { reason, phone = "", notes = "" } = req.body || {};
    if (typeof reason !== "string" || !reason.trim() || reason.trim().length > 160) {
        return res.status(400).json({ error: "Provide a reason for your appointment (up to 160 characters)." });
    }
    if (typeof phone !== "string" || phone.trim().length > 40) {
        return res.status(400).json({ error: "Phone number must be 40 characters or fewer." });
    }
    if (typeof notes !== "string" || notes.trim().length > 1000) {
        return res.status(400).json({ error: "Appointment notes must be 1,000 characters or fewer." });
    }

    const appointmentId = new ObjectId(req.params.appointmentId);
    const patientId = String(req.patientUser.id);
    const result = await appointmentsCollection.updateOne(
        {
            _id: appointmentId,
            patientId,
            status: "booked",
            $or: [
                { bookingStatus: "pending" },
                { bookingStatus: "rejected" },
                { bookingStatus: { $exists: false } },
            ],
        },
        {
            $set: {
                reason: reason.trim(),
                patientPhone: phone.trim(),
                notes: notes.trim(),
                bookingStatus: "pending",
                updatedAt: new Date(),
            },
            $unset: { reviewedAt: "", reviewedByDoctorId: "" },
        },
    );

    if (!result.matchedCount) {
        const appointment = await appointmentsCollection.findOne({ _id: appointmentId, patientId });
        if (!appointment) return res.status(404).json({ error: "Appointment not found in your bookings." });
        return res.status(409).json({ error: "This appointment is approved and can no longer be changed." });
    }

    const updated = await appointmentsCollection.findOne({ _id: appointmentId, patientId });
    const { _id, patientId: _patientId, ...appointmentData } = updated;
    return res.json({ appointment: { ...appointmentData, id: String(_id) } });
});

app.delete("/api/patient/appointments/:appointmentId", requirePatient, async (req, res) => {
    if (!ObjectId.isValid(req.params.appointmentId)) {
        return res.status(400).json({ error: "Provide a valid appointment ID." });
    }

    const appointmentId = new ObjectId(req.params.appointmentId);
    const patientId = String(req.patientUser.id);
    const result = await appointmentsCollection.updateOne(
        {
            _id: appointmentId,
            patientId,
            status: "booked",
            $or: [
                { bookingStatus: "pending" },
                { bookingStatus: "rejected" },
                { bookingStatus: { $exists: false } },
            ],
        },
        {
            $set: { status: "available", updatedAt: new Date() },
            $unset: {
                patientId: "",
                patientName: "",
                patientEmail: "",
                patientPhone: "",
                reason: "",
                notes: "",
                bookingStatus: "",
                bookingCode: "",
                reviewedAt: "",
                reviewedByDoctorId: "",
            },
        },
    );

    if (!result.matchedCount) {
        const appointment = await appointmentsCollection.findOne({ _id: appointmentId, patientId });
        if (!appointment) return res.status(404).json({ error: "Appointment not found in your bookings." });
        return res.status(409).json({ error: "This appointment is approved and can no longer be cancelled." });
    }

    return res.json({ success: true });
});

app.post("/api/doctor/appointments", requireDoctor, async (req, res) => {
    const { date, time, duration } = req.body || {};
    const appointmentDuration = Number(duration);

    if (typeof date !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(date)) {
        return res.status(400).json({ error: "Provide a valid appointment date." });
    }
    const parsedDate = new Date(`${date}T00:00:00.000Z`);
    if (Number.isNaN(parsedDate.getTime()) || parsedDate.toISOString().slice(0, 10) !== date) {
        return res.status(400).json({ error: "Provide a real calendar date." });
    }
    if (typeof time !== "string" || !/^([01]\d|2[0-3]):[0-5]\d$/.test(time)) {
        return res.status(400).json({ error: "Provide a valid appointment time." });
    }
    if (![15, 30, 45, 60].includes(appointmentDuration)) {
        return res.status(400).json({ error: "Appointment length must be 15, 30, 45, or 60 minutes." });
    }

    const doctorId = String(req.doctorUser.id);
    const alreadyAdded = await appointmentsCollection.findOne({
        doctorId,
        date,
        time,
        status: "available",
    });
    if (alreadyAdded) {
        return res.status(409).json({ error: "You already published an appointment at this time." });
    }

    const appointment = {
        doctorId,
        doctorName: req.doctorUser.name,
        doctorEmail: req.doctorUser.email,
        date,
        time,
        duration: appointmentDuration,
        status: "available",
        approvalStatus: "pending",
        createdAt: new Date(),
        updatedAt: new Date(),
    };
    const result = await appointmentsCollection.insertOne(appointment);
    return res.status(201).json({
        appointment: { ...appointment, id: String(result.insertedId) },
    });
});

app.get("/api/doctor/appointments", requireDoctor, async (req, res) => {
    const appointments = await appointmentsCollection
        .find({ doctorId: String(req.doctorUser.id) })
        .project({ doctorEmail: 0 })
        .sort({ date: 1, time: 1 })
        .toArray();

    return res.json({
        appointments: appointments.map(({ _id, ...appointment }) => ({
            ...appointment,
            id: String(_id),
        })),
    });
});

app.patch("/api/doctor/appointments/:appointmentId/decision", requireDoctor, async (req, res) => {
    if (!ObjectId.isValid(req.params.appointmentId)) {
        return res.status(400).json({ error: "Provide a valid appointment ID." });
    }

    const { decision } = req.body || {};
    if (!["approved", "rejected"].includes(decision)) {
        return res.status(400).json({ error: "Decision must be approved or rejected." });
    }

    const appointmentId = new ObjectId(req.params.appointmentId);
    const doctorId = String(req.doctorUser.id);
    const result = await appointmentsCollection.updateOne(
        {
            _id: appointmentId,
            doctorId,
            status: "booked",
            $or: [{ bookingStatus: "pending" }, { bookingStatus: { $exists: false } }],
        },
        {
            $set: {
                bookingStatus: decision,
                reviewedByDoctorId: doctorId,
                reviewedAt: new Date(),
                updatedAt: new Date(),
            },
        },
    );

    if (!result.modifiedCount) {
        const appointment = await appointmentsCollection.findOne({ _id: appointmentId, doctorId });
        if (!appointment) return res.status(404).json({ error: "Appointment request not found in your schedule." });
        return res.status(409).json({ error: "This appointment request has already been reviewed." });
    }

    const updated = await appointmentsCollection.findOne({ _id: appointmentId, doctorId });
    const { _id, doctorEmail: _doctorEmail, ...appointmentData } = updated;
    return res.json({ appointment: { ...appointmentData, id: String(_id) } });
});

app.patch("/api/doctor/appointments/:appointmentId", requireDoctor, async (req, res) => {
    if (!ObjectId.isValid(req.params.appointmentId)) {
        return res.status(400).json({ error: "Provide a valid appointment ID." });
    }

    const { date, time, duration } = req.body || {};
    const appointmentDuration = Number(duration);
    if (typeof date !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(date)) {
        return res.status(400).json({ error: "Provide a valid appointment date." });
    }
    const parsedDate = new Date(`${date}T00:00:00.000Z`);
    if (Number.isNaN(parsedDate.getTime()) || parsedDate.toISOString().slice(0, 10) !== date) {
        return res.status(400).json({ error: "Provide a real calendar date." });
    }
    if (typeof time !== "string" || !/^([01]\d|2[0-3]):[0-5]\d$/.test(time)) {
        return res.status(400).json({ error: "Provide a valid appointment time." });
    }
    if (![15, 30, 45, 60].includes(appointmentDuration)) {
        return res.status(400).json({ error: "Appointment length must be 15, 30, 45, or 60 minutes." });
    }

    const appointmentId = new ObjectId(req.params.appointmentId);
    const doctorId = String(req.doctorUser.id);
    const appointment = await appointmentsCollection.findOne({ _id: appointmentId, doctorId });
    if (!appointment) return res.status(404).json({ error: "Appointment not found in your schedule." });

    const duplicate = await appointmentsCollection.findOne({
        doctorId,
        date,
        time,
        _id: { $ne: appointmentId },
    });
    if (duplicate) return res.status(409).json({ error: "You already have an appointment at this time." });

    await appointmentsCollection.updateOne(
        { _id: appointmentId, doctorId },
        { $set: { date, time, duration: appointmentDuration, updatedAt: new Date() } },
    );
    const updated = await appointmentsCollection.findOne({ _id: appointmentId, doctorId });
    const { _id, doctorEmail: _doctorEmail, ...appointmentData } = updated;
    return res.json({ appointment: { ...appointmentData, id: String(_id) } });
});

app.delete("/api/doctor/appointments/:appointmentId", requireDoctor, async (req, res) => {
    if (!ObjectId.isValid(req.params.appointmentId)) {
        return res.status(400).json({ error: "Provide a valid appointment ID." });
    }

    const result = await appointmentsCollection.deleteOne({
        _id: new ObjectId(req.params.appointmentId),
        doctorId: String(req.doctorUser.id),
    });
    if (!result.deletedCount) return res.status(404).json({ error: "Appointment not found in your schedule." });
    return res.json({ success: true });
});

app.listen(port, () => {
    console.log(`Doctor Tracker API listening on port ${port}`);
});
