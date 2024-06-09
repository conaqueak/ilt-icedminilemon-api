import nodemailer from 'nodemailer';

const mailboxHost = '127.0.0.1';
const mailboxPort = 25;

export function sendRegisterVerificationCode(address, nickname, code) {
	// 创建一个邮件传输器
	const transporter = nodemailer.createTransport({
		host: mailboxHost, // SMTP 服务器地址
		port: mailboxPort, // SMTP 端口
		auth: {
			user: 'customer-service@icedminilemon.com', // 发件邮箱
			pass: 'admin' // 发件邮箱密码
		}
	});

	// 定义邮件选项
	const options = {
		from: '"凍小檸客户服务" <customer-service@icedminilemon.com>', // 发件人
		to: address, // 收件人
		subject: '您的凍小檸电子邮箱验证码', // 邮件主题
		html: `尊敬的${nickname}：感谢您注册凍小檸，您的电子邮箱验证码是${code}，该验证码3分钟内有效，请勿透露给他人。` // 邮件正文（可直接传输HTML）
	};

	// 发送邮件
	transporter.sendMail(options, function (error, info) {
		if (error) {
			console.error(`未能向 ${address} 发送电子邮箱验证码邮件（账号注册），错误报告：${error}`);
		} else {
			console.log(`成功向 ${address} 发送电子邮箱验证码邮件（账号注册）。`);
		}
	});
}

export function sendLoginVerificationCode(address, nickname, code) {
	// 创建一个邮件传输器
	const transporter = nodemailer.createTransport({
		host: mailboxHost, // SMTP 服务器地址
		port: mailboxPort, // SMTP 端口
		auth: {
			user: 'customer-service@icedminilemon.com', // 发件邮箱
			pass: 'admin' // 发件邮箱密码
		}
	});

	// 定义邮件选项
	const options = {
		from: '"凍小檸客户服务" <customer-service@icedminilemon.com>', // 发件人
		to: address, // 收件人
		subject: '您的凍小檸电子邮箱验证码', // 邮件主题
		html: `尊敬的${nickname}：您正在登录您的凍小檸账号，您的电子邮箱验证码是${code}，该验证码3分钟内有效，请勿透露给他人。` // 邮件正文（可直接传输HTML）
	};

	// 发送邮件
	transporter.sendMail(options, function (error, info) {
		if (error) {
			console.error(`未能向 ${address} 发送电子邮箱验证码邮件（账号登录），错误报告：${error}`);
		} else {
			console.log(`成功向 ${address} 发送电子邮箱验证码邮件（账号登录）。`);
		}
	});
}

export function sendResetVerificationCode(address, nickname, code) {
	// 创建一个邮件传输器
	const transporter = nodemailer.createTransport({
		host: mailboxHost, // SMTP 服务器地址
		port: mailboxPort, // SMTP 端口
		auth: {
			user: 'customer-service@icedminilemon.com', // 发件邮箱
			pass: 'admin' // 发件邮箱密码
		}
	});

	// 定义邮件选项
	const options = {
		from: '"凍小檸客户服务" <customer-service@icedminilemon.com>', // 发件人
		to: address, // 收件人
		subject: '您的凍小檸电子邮箱验证码', // 邮件主题
		html: `尊敬的${nickname}：您正在重置您凍小檸账号的认证密码，您的电子邮箱验证码是${code}，该验证码3分钟内有效，请勿透露给他人。` // 邮件正文（可直接传输HTML）
	};

	// 发送邮件
	transporter.sendMail(options, function (error, info) {
		if (error) {
			console.error(`未能向 ${address} 发送电子邮箱验证码邮件（重置密码），错误报告：${error}`);
		} else {
			console.log(`成功向 ${address} 发送电子邮箱验证码邮件（重置密码）。`);
		}
	});
}