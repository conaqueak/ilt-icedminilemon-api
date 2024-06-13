import express from 'express';
import * as controller from '../controllers/authentication.js';

const router = express.Router();

router.post('/register', controller.register);
router.post('/login', controller.login);
router.post('/reset', controller.reset);

export default router;