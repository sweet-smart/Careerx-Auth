const express = require("express");
const mongoose = require("mongoose");
const dotenv = require("dotenv");
const bcrypt = require("bcryptjs");
const Auth = require("./authModel");
const jwt = require("jsonwebtoken");
dotenv.config();

const app = express();
app.use(express.json());

const PORT = process.env.PORT || 8000;

mongoose
  .connect(process.env.MONGODB_URL)
  .then(() => {
    console.log("Connected to MongoDB");
    app.listen(PORT, () => {
      console.log(`Server is running on port ${PORT}`);
    });
  })
  .catch((err) => {
    console.error("MongoDB connection error:", err.message);
  });

app.post("/sign-up", async (req, res) => {
  try {
    const { email, password, firstName, lastName, state } = req.body;

    if (!email) {
      return res.status(400).json({ message: "Please add your email" });
    }

    if (!password) {
      return res.status(400).json({ message: "Please add your password" });
    }

    const existingUser = await Auth.findOne({ email });
    if (existingUser) {
      return res.status(400).json({ message: "User already exists" });
    }

    if (password.length < 6) {
      return res
        .status(400)
        .json({ message: "Password must be a min of least 6 characters" });
    }

    const hashedPassword = await bcrypt.hash(password, 12);

    const newUser = new Auth({
      email,
      password: hashedPassword,
      firstName,
      lastName,
      state,
    });

    await newUser.save();

    res.status(201).json({
      message: "User account created successfully",
      newUser: { email, firstName, lastName, state },
    });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

app.post("/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res
        .status(400)
        .json({ message: "Please provide email and password" });
    }

    const user = await Auth.findOne({ email })//.select("-password");
    if (!user) {
      return res.status(404).json({ message: "User account does not exist." });
    }
    
    const isMatch = await bcrypt.compare(password, user?.password);

    if (!isMatch) {
      return res.status(400).json({ message: "Incorrect email or password" });
    }

  const accessToken = jwt.sign({
    id: user?._id },
    process.env.ACCESS_Token, {
    expiresIn: "5m",
 });


 const refreshToken = jwt.sign({
        id: user?._id },
       process.env.REFRESH_Token,
       {expiresIn:"30d"}
 )


    res.status(200).json({
      message: "Login successful",
        accessToken,
      user:{
        email: user?.email,
        firstName: user?.firstName,
        lastName: user?.lastName,
        state: user?.state,

      }
    });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});
