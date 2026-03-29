const mongoose = require("mongoose");
let bcrypt = require('bcrypt')

const userSchema = new mongoose.Schema(
  {
    username: {
      type: String,
      required: [true, "Username is required"],
      unique: true
    },

    password: {
      type: String,
      required: [true, "Password is required"]
    },

    email: {
      type: String,
      required: [true, "Email is required"],
      unique: true,
      lowercase: true,
      match: [/^\S+@\S+\.\S+$/, "Invalid email format"]
    },

    fullName: {
      type: String,
      default: ""
    },

    avatarUrl: {
      type: String,
      default: "https://i.sstatic.net/l60Hf.png"
    },

    status: {
      type: Boolean,
      default: false
    },

    role: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "role",
      required: true
    },

    loginCount: {
      type: Number,
      default: 0,
      min: [0, "Login count cannot be negative"]
    },
    isDeleted: {
      type: Boolean,
      default: false
    },
    forgotPasswordToken: {
      type: String
    },
    forgotPasswordTokenExp: {
      type: Date
    },
  },
  {
    timestamps: true
  }
);

userSchema.pre('save', async function () {
  // Kiểm tra password đã được hash chưa (bcrypt hash bắt đầu với $2b$)
  if (this.password && !this.password.startsWith('$2b$')) {
    let salt = await bcrypt.genSalt(10);
    let hash = await bcrypt.hash(this.password, salt);
    this.password = hash;
  }
});

module.exports = mongoose.model("user", userSchema);