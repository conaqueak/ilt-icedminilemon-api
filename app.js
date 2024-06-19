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

// 定义中间件
app.use(helmet());
app.use(cors()); // 开放跨域资源访问
app.use(express.json({ limit: '2mb' })); // 限制请求大小为2MB
app.use(express.urlencoded({ extended: false })); // 开放urlencoded类型数据接收
app.use(express.json()); // 开放JSON类型数据接收

// 移除响应标头信息
app.use((req, res, next) => {
	res.removeHeader('X-Powered-By');
	res.removeHeader('X-Ratelimit-Limit');
	res.removeHeader('X-Ratelimit-Remaining');
	res.removeHeader('X-Ratelimit-Reset');
	next();
});

// 创建一个限制请求频率的实例
const limiter = rateLimit({
	windowMs: 60 * 60 * 1000, // 一小时内
	max: 10000, // 最多允许发出10000个请求
	message: "IML Warning: Too Many Requests"
});
// 创建中间件限制请求频率
app.use(limiter);

// 路由
import authenticationRouter from './routes/authentication.js';
import generalRouter from './routes/general.js';
import userRouter from './routes/user.js';

app.use('/api/auth', authenticationRouter);
app.use('/api/gen', generalRouter);
app.use('/api/user', userRouter);

app.post('/', (req, res) => {
	res.send('This is default content from IML backend.');
});

app.get('/', (req, res) => {
	res.send('This is default content from IML backend.');
});

// 异常捕获与处理
process.on('uncaughtException', (error) => {
	console.error('未捕获的异常:', error);
	// process.exit(1); // 根据需求决定是否退出进程
});

process.on('unhandledRejection', (reason, promise) => {
	console.error('未处理的拒绝:', reason);
});