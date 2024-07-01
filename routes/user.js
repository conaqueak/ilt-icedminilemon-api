import express from 'express';
import * as controller from '../controllers/user.js';

const router = express.Router();

router.post('/get-device-list', controller.getDeviceList);
router.post('/remove-device', controller.removeDevice);

router.post('/get-token-list', controller.getTokenList);
router.post('/remove-token', controller.removeToken);

router.post('/upload-avatar', controller.uploadAvatar);

router.post('/create-user', controller.createUser);
router.post('/get-user-list', controller.getUserList);
router.post('/delete-user', controller.deleteUser);
router.post('/update-user', controller.updateUser);

export default router;