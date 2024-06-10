import express from 'express';
import * as controller from '../controllers/general.js';

const router = express.Router();

router.post('/get-server-pub-key', controller.getServerPublicKey);

export default router;