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

if (!process.env.MONGODB_URL) throw new Error("MONGODB_URL is not set");
if (!process.env.BETTER_AUTH_SECRET) {
  throw new Error("BETTER_AUTH_SECRET must match the frontend Better Auth secret");
}

const mongoClient = new MongoClient(process.env.MONGODB_URL);
await mongoClient.connect();

const db = mongoClient.db("doctor-tracker");
const appointmentsCollection = db.collection("appointments");


const auth = betterAuth({
  baseURL: process.env.BETTER_AUTH_URL || "http://localhost:3000",
  secret: process.env.BETTER_AUTH_SECRET,
  database: mongodbAdapter(db, { client: mongoClient }),
  user: {
    additionalFields: {
      role: { type: "string", required: false, input: true, returned: true },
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

app.get("/", (_req, res) => {
  res.json({ name: "Doctor Tracker API", status: "ok" });
});

app.get("/api/patient/appointments/available", async (_req, res) => {
  const appointments = await appointmentsCollection
    .find({ status: "available" })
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

  const appointmentId = new ObjectId(req.params.appointmentId);
  const result = await appointmentsCollection.updateOne(
    { _id: appointmentId, status: "available" },
    {
      $set: {
        status: "booked",
        patientId: String(req.patientUser.id),
        patientName: req.patientUser.name,
        patientEmail: req.patientUser.email,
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
    createdAt: new Date(),
    updatedAt: new Date(),
  };
  const result = await appointmentsCollection.insertOne(appointment);
  return res.status(201).json({
    appointment: { ...appointment, id: String(result.insertedId) },
  });
});

app.listen(port, () => {
  console.log(`Doctor Tracker API listening on port ${port}`);
});
