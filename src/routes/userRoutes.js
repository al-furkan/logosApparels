const express = require("express");
const router = express.Router();
const UserController = require("../controllers/UserController");
const authMiddleware = require("../middleware/authMiddleware");

router.get("/", authMiddleware, UserController.getAllUsers); // admin only in controller
router.delete("/:id", authMiddleware, UserController.deleteUser);

module.exports = router;
