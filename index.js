require("dotenv").config();
const express = require("express");
const http = require("http");
const cors = require("cors");
const app = express();
app.use(cors());
const server = http.createServer(app);
app.use(express.json());
const connectToMongo = require("./db");
const authRoutes = require("./routes/auth");

const PORT = process.env.PORT || 5000;

connectToMongo();

app.use("/api/auth", authRoutes);


app.get("/", (req, res) => {
  res.send("Hello, Express Server is running");
});

server.listen(PORT, () => {
  console.log(`Server running at http://localhost:${PORT}`);
});
