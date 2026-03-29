var express = require('express');
var router = express.Router();
let userController = require('../controllers/users')
let bcrypt = require('bcrypt')
let jwt = require('jsonwebtoken')
let { checkLogin } = require('../utils/authHandler')
let crypto = require('crypto')
let roleModel = require('../schemas/roles')
let userModel = require('../schemas/users')


router.post('/register', async function (req, res, next) {
  // Tìm role USER mặc định
  let userRole = await roleModel.findOne({ name: 'USER' });
  if (!userRole) {
    res.status(400).send({ message: 'Role USER không tồn tại' });
    return;
  }
  let newUser = await userController.CreateAnUser(
    req.body.username,
    req.body.password,
    req.body.email,
    userRole._id
  )
  res.send(newUser)
});
router.post('/login', async function (req, res, next) {
  let { username, password } = req.body;
  let getUser = await userController.FindByUsername(username);
  if (!getUser) {
    res.status(404).send({
      message: "username khong ton tai hoac thong tin dang nhap sai"
    })
    return;
  }
  let result = bcrypt.compareSync(password, getUser.password);
  if (result) {
    let token = jwt.sign({
      id: getUser._id,
      exp: Date.now() + 3600 * 1000
    }, "HUTECH")
    res.cookie("token", token, {
      httpOnly: true,
      maxAge: 60 * 60 * 1000
    });
    res.send(token)
  } else {
    res.status(404).send({
      message: "username khong ton tai hoac thong tin dang nhap sai"
    })
  }
});
//localhost:3000
router.get('/me', checkLogin, async function (req, res, next) {
  let user = await userController.FindByID(req.userId);
  res.send(user)
});
router.post('/logout', checkLogin, function (req, res, next) {
  res.cookie('token', null, {
    maxAge: 0,
    httpOnly: true
  })
  res.send("logout")
})
router.post('/changepassword', checkLogin, async function (req, res, next) {
  let { oldPassword, newPassword } = req.body;
  let user = await userController.FindByID(req.userId);
  if (bcrypt.compareSync(oldPassword, user.password)) {
    let hashedPassword = bcrypt.hashSync(newPassword, 10);
    user.password = hashedPassword;
    await user.save();
    res.send({message: "da cap nhat password"})
  } else {
    res.status(400).send({message: "mat khau cu khong dung"})
  }
})
router.post('/forgotpassword', async function (req, res, next) {
  let email = req.body.email;
  let user = await userController.FindByEmail(email);
  if (user) {
    user.forgotPasswordToken = crypto.randomBytes(31).toString('hex');
    user.forgotPasswordTokenExp = new Date(Date.now() + 10 * 60 * 1000);
    console.log(user.forgotPasswordToken);
    await user.save();
    res.send("gui mail reset pass")
    return;
  }
  res.send("email khong ton tai")
})
router.post('/resetpassword/:token', async function (req, res, next) {
  let token = req.params.token;
  let newPassword = req.body.password;
  let getUser =  await userController.FindByToken(token);
  console.log(getUser);
  if (getUser) {
    getUser.password = newPassword;
    getUser.forgotPasswordToken = '';
    getUser.forgotPasswordTokenExp = null;
    await getUser.save()
    res.send(" da cap nhat")
  } else {
    res.send("loi token")
  }
})


//Bootstrap - Tạo roles và users test
router.post('/bootstrap', async function (req, res) {
  // 1. Xóa dữ liệu cũ
  try {
    await userModel.deleteMany({});
    await roleModel.deleteMany({});
    console.log('✓ Đã xóa dữ liệu cũ');
  } catch (error) {
    res.status(500).send({
      message: 'Lỗi khi xóa dữ liệu cũ',
      error: error.message
    });
    return;
  }

  // 2. Tạo roles
  let roles = [];
  let adminRole, modRole, userRole;
  try {
    adminRole = new roleModel({
      name: 'ADMIN',
      description: 'Administrator - Full access'
    });
    await adminRole.save();
    roles.push(adminRole);
    console.log('✓ Đã tạo ADMIN role');

    modRole = new roleModel({
      name: 'MODERATOR',
      description: 'Moderator - Read all, Create/Update products'
    });
    await modRole.save();
    roles.push(modRole);
    console.log('✓ Đã tạo MODERATOR role');

    userRole = new roleModel({
      name: 'USER',
      description: 'Regular user - View products only'
    });
    await userRole.save();
    roles.push(userRole);
    console.log('✓ Đã tạo USER role');
  } catch (error) {
    res.status(500).send({
      message: 'Lỗi khi tạo roles',
      error: error.message
    });
    return;
  }

  // 3. Tạo users
  let users = [];
  try {
    // Không hash password ở đây, để pre-save hook trong schema lo
    let newAdmin = new userModel({
      username: 'admin',
      password: 'admin123',  // pre-save hook sẽ hash
      email: 'admin@example.com',
      fullName: 'Administrator',
      role: adminRole._id,
      status: true
    });
    await newAdmin.save();
    users.push(newAdmin);
    console.log('✓ Đã tạo admin user');

    let newMod = new userModel({
      username: 'mod',
      password: 'mod123',  // pre-save hook sẽ hash
      email: 'mod@example.com',
      fullName: 'Moderator',
      role: modRole._id,
      status: true
    });
    await newMod.save();
    users.push(newMod);
    console.log('✓ Đã tạo mod user');

    let newUser = new userModel({
      username: 'user',
      password: 'user123',  // pre-save hook sẽ hash
      email: 'user@example.com',
      fullName: 'Regular User',
      role: userRole._id,
      status: true
    });
    await newUser.save();
    users.push(newUser);
    console.log('✓ Đã tạo user');
  } catch (error) {
    res.status(500).send({
      message: 'Lỗi khi tạo users',
      error: error.message
    });
    return;
  }

  // Thành công
  res.send({
    message: 'Bootstrap completed - Database reset!',
    roles: roles,
    users: users
  });
});


module.exports = router;


//mongodb
