import express from 'express';
import * as controller from '../controllers/authentication.js';

const router = express.Router();

router.post('/register', controller.register);
router.post('/login', controller.login);
router.post('/reset', controller.reset);

router.post('/create-register-ver-code', controller.createRegisterVerificationCode);
router.post('/create-login-ver-code', controller.createLoginVerificationCode);
router.post('/create-reset-ver-code', controller.createResetVerificationCode);

router.post('/check-email-exist', controller.checkEmailAddressExistence);
router.post('/check-user-token-valid', controller.checkUserTokenValidity);

export default router;