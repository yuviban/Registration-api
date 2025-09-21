const express = require("express");
const bcrypt = require("bcrypt");
const { body, validationResult } = require("express-validator");
const User = require("../models/User");
const jwt = require("jsonwebtoken");
const router = express.Router();

// Login route
router.post(
  "/login",
  [
    body("identifier", "Please enter a valid username or email").notEmpty(),
    body("password", "Password is required").exists(),
  ],
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).json({ errors: errors.array() });
    }

    const { identifier, password } = req.body;

    try {
      // Check user exists by email OR username
      const user = await User.findOne({
        $or: [{ email: identifier }, { username: identifier }],
      });

      if (!user) {
        return res
          .status(400)
          .json({ errors: [{ msg: "Invalid Username/Email or password" }] });
      }

      // Compare password
      const isMatch = await bcrypt.compare(password, user.password);
      if (!isMatch) {
        return res
          .status(400)
          .json({ errors: [{ msg: "Invalid Username/Email or password" }] });
      }

      // Generate JWT
      const token = jwt.sign(
        { id: user._id, email: user.email, username: user.username },
        process.env.JWT_SECRET || "mysecretkey",
        { expiresIn: "1h" }
      );

      res.json({
        message: "Login successful",
        token,
        user: {
          id: user._id,
          email: user.email,
          username: user.username,
        },
      });
    } catch (err) {
      res.status(500).json({ error: err.message });
    }
  }
);


// Signup Route
router.post(
  "/signup",
  [
    body("firstName", "First name is required").trim().notEmpty(),
    body("lastName", "Last name is required").trim().notEmpty(),
    body("username", "Username must be at least 3 characters long")
      .trim()
      .isLength({ min: 3 }),
    body("email", "Please enter a valid email").isEmail().normalizeEmail(),
    body("password", "Password must be at least 6 characters long").isLength({ min: 6 })
  ],
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).json({ errors: errors.array() });
    }

    try {
      const { firstName, lastName, username, email, password } = req.body;

      // Check if user already exists
      const existingUser = await User.findOne({ $or: [{ email }, { username }] });
      if (existingUser) {
        return res.status(400).json({
          errors: [{ msg: "Email or Username already exists" }]
        });
      }

      // Hash password
      const hashedPassword = await bcrypt.hash(password, 10);

      // Create new user
      const newUser = new User({
        firstName,
        lastName,
        username,
        email,
        password: hashedPassword
      });

      await newUser.save();
      res.status(201).json({
        message: "User registered successfully",
        user: { id: newUser._id, email: newUser.email, username: newUser.username }
      });
    } catch (err) {
      res.status(500).json({ errors: [{ msg: err.message }] });
    }
  }


);

router.post(
  "/forgot-password",
  [body("email", "Please provide a valid email").isEmail()],
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).json({ errors: errors.array() });
    }

    const { email } = req.body;

    try {
      const user = await User.findOne({ email });
      if (!user) {
        return res
          .status(400)
          .json({ errors: [{ msg: "User with this email does not exist" }] });
      }

      // Generate reset token
      const resetToken = jwt.sign(
        { id: user._id },
        process.env.JWT_SECRET || "mysecretkey",
        { expiresIn: "15m" } // token valid for 15 minutes
      );

      // Ideally, save this token in DB against the user
      user.resetPasswordToken = resetToken;
      user.resetPasswordExpires = Date.now() + 15 * 60 * 1000; // 15 minutes
      await user.save();

      // For now, just return the token (in real app, send via email)
      res.json({
        message: "Password reset token generated. (Send this via email)",
        resetToken,
      });
    } catch (err) {
      res.status(500).json({ error: err.message });
    }
  }
);

// Reset Password Route
router.post(
  "/reset-password",
  [
    body("token", "Token is required").notEmpty(),
    body("newPassword", "Password must be at least 6 characters").isLength({ min: 6 }),
    body("confirmPassword", "Confirm password must be at least 6 characters").isLength({ min: 6 }),
  ],
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).json({ errors: errors.array() });
    }

    const { token, newPassword, confirmPassword } = req.body;

    // Check if newPassword and confirmPassword match
    if (newPassword !== confirmPassword) {
      return res.status(400).json({ errors: [{ msg: "Passwords do not match" }] });
    }

    try {
      // Verify token
      const decoded = jwt.verify(token, process.env.JWT_SECRET || "mysecretkey");

      const user = await User.findById(decoded.id);
      if (
        !user ||
        user.resetPasswordToken !== token ||
        user.resetPasswordExpires < Date.now()
      ) {
        return res.status(400).json({ errors: [{ msg: "Invalid or expired token" }] });
      }

      // Hash new password
      const hashedPassword = await bcrypt.hash(newPassword, 10);

      user.password = hashedPassword;
      user.resetPasswordToken = undefined;
      user.resetPasswordExpires = undefined;

      await user.save();

      res.json({ message: "Password reset successful" });
    } catch (err) {
      res.status(500).json({ error: err.message });
    }
  }
);



module.exports = router;
