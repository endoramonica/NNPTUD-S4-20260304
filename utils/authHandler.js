let userController = require('../controllers/users')
let jwt = require('jsonwebtoken')
let fs = require('fs')
let path = require('path')

let publicKey = fs.readFileSync(path.join(__dirname, '../public.pem'), 'utf8')

module.exports = {
    CheckLogin: async function (req, res, next) {
        try {
            if (!req.headers.authorization || !req.headers.authorization.startsWith("Bearer")) {
                res.status(401).send({ message: "ban chua dang nhap" })
                return;
            }
            let token = req.headers.authorization.split(" ")[1];
            let result = jwt.verify(token, publicKey, { algorithms: ['RS256'] })
            if (result.exp * 1000 < Date.now()) {
                res.status(401).send({ message: "token het han" })
                return;
            }
            let user = await userController.GetAnUserById(result.id);
            if (!user) {
                res.status(401).send({ message: "nguoi dung khong ton tai" })
                return;
            }
            req.user = user;
            next()
        } catch (error) {
            res.status(401).send({ message: "ban chua dang nhap" })
        }
    }
}
