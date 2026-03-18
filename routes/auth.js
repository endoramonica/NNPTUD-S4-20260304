var express = require("express");
var router = express.Router();
let userController = require('../controllers/users')
let bcrypt = require('bcrypt')
let jwt = require('jsonwebtoken')
let fs = require('fs')
let path = require('path')
const { CheckLogin } = require("../utils/authHandler");
const { ChangePasswordValidator, validatedResult } = require("../utils/validateHandler");

let privateKey = fs.readFileSync(path.join(__dirname, '../private.pem'), 'utf8')

router.post('/register', async function (req, res, next) {
    try {
        let { username, password, email } = req.body;
        let newUser = await userController.CreateAnUser(
            username, password, email, "69b0ddec842e41e8160132b8"
        )
        res.send(newUser)
    } catch (error) {
        res.status(400).send({ message: error.message })
    }
})

router.post('/login', async function (req, res, next) {
    try {
        let { username, password } = req.body;
        let user = await userController.GetAnUserByUsername(username);
        if (!user) {
            return res.status(401).send({ message: "thong tin dang nhap sai" })
        }
        if (user.lockTime > Date.now()) {
            return res.status(403).send({ message: "ban dang bi ban" })
        }
        if (bcrypt.compareSync(password, user.password)) {
            user.loginCount = 0;
            await user.save()
            let token = jwt.sign({ id: user._id }, privateKey, {
                algorithm: 'RS256',
                expiresIn: '1h'
            })
            res.send({ token })
        } else {
            user.loginCount++;
            if (user.loginCount >= 3) {
                user.loginCount = 0;
                user.lockTime = Date.now() + 3600 * 1000
            }
            await user.save()
            res.status(401).send({ message: "thong tin dang nhap sai" })
        }
    } catch (error) {
        res.status(500).send({ message: error.message })
    }
})

router.get('/me', CheckLogin, function (req, res, next) {
    res.send(req.user)
})

router.post('/change-password', CheckLogin, ChangePasswordValidator, validatedResult, async function (req, res, next) {
    try {
        let user = req.user;
        let { oldPassword, newPassword } = req.body;

        if (!bcrypt.compareSync(oldPassword, user.password)) {
            return res.status(400).send({ message: "Mat khau cu khong dung" })
        }

        let salt = bcrypt.genSaltSync(10);
        user.password = bcrypt.hashSync(newPassword, salt);
        // Đánh dấu password đã modified để bypass pre-save hook hash lại
        user.markModified('password')
        // Dùng updateOne để tránh pre-save hook hash lại lần nữa
        await user.constructor.updateOne({ _id: user._id }, { password: user.password })

        res.send({ message: "Doi mat khau thanh cong" })
    } catch (error) {
        res.status(500).send({ message: error.message })
    }
})

module.exports = router;
