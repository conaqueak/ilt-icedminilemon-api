import fs from 'fs';
import cors from 'cors';
import http from 'http';
import https from 'https';
import express from 'express';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import { createRequire } from 'module';

const require = createRequire(import.meta.url);
const config = require('./config.json');

// 建立服务器
const app = express();
const name = '后端服务器';
const port = 4000;

const createServer = () => {
	if (config.ENVIRONMENT === 'DEVELOPMENT') {
		// 开发模式
		return http.createServer(app).listen(port, () => {
			console.log(`[服务器] 正在使用HTTP接口在${port}端口启动${name}服务。`);
		});
	} else {
		// 生产模式
		const serverOptions = {
			key: fs.readFileSync('./certs/9464515_icedminilemon.com.key'),
			cert: fs.readFileSync('./certs/9464515_icedminilemon.com.pem')
		}
		return https.createServer(serverOptions, app).listen(port, () => {
			console.log(`[服务器] 正在使用HTTPS接口在${port}端口启动${name}服务。`);
		});
	}
}

const server = createServer();