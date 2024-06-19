import express from 'express';
import * as controller from '../controllers/user.js';

const router = express.Router();

router.post('/get-device-list', controller.getDeviceList);

export default router;