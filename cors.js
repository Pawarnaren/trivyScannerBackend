const cors = require("cors");

const DEFAULT_ORIGINS = [
  "https://trivyscannerfrontend.netlify.app",
  "http://localhost:5173",
  "http://localhost:5001",
];

function parseAllowedOrigins() {
  const fromEnv = process.env.ALLOWED_ORIGINS?.split(",")
    .map((origin) => origin.trim())
    .filter(Boolean);

  return fromEnv?.length ? fromEnv : DEFAULT_ORIGINS;
}

const allowedOrigins = parseAllowedOrigins();

const corsOptions = {
  origin(origin, callback) {
    // Same-origin requests and tools like curl/Postman often omit Origin.
    if (!origin || allowedOrigins.includes(origin)) {
      callback(null, true);
      return;
    }

    callback(null, false);
  },
  methods: ["GET", "POST", "OPTIONS"],
  allowedHeaders: ["Content-Type", "Authorization"],
  credentials: true,
  maxAge: 86400,
};

module.exports = {
  allowedOrigins,
  corsMiddleware: cors(corsOptions),
};
