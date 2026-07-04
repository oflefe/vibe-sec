app.use(cors({ origin: "*", credentials: true }));
res.setHeader("Access-Control-Allow-Origin", "*");
const appConfig = { allow_origins: ["*"], allow_credentials: True };
if (process.env.NODE_ENV === "development") return next();
