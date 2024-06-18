import fs from 'fs';
import bcrypt from 'bcrypt';
import createDatabasePool from '../utils/database.js';
import * as dateFormatter from '../utils/dateFormatter.js';
import * as mailbox from '../utils/mailbox.js';
import * as encryption from '../utils/encryption.js';
import * as identifier from '../utils/identifier.js';

const database = createDatabasePool();

// 注册
export async function register(req, res) {
	try {
		// 从请求体的 body 属性中获取请求携带的数据
		let data = req.body;
		// 对数据进行解密
		data = encryption.decrypt(data.encryptedData, data.encryptedSymKey);
		// 将数据从字符串形式还原为对象形式
		data = JSON.parse(data);
		// 设定验证码用途
		const verificationCodeUsage = 'register';

		if (
			// 检查是否存在空栏位
			!data.email ||
			!data.password ||
			!data.nickname ||
			!data.verificationCode ||
			data.device === undefined ||
			// 检查电子邮箱是否符合规定
			data.email.length === 0 ||
			data.email.length > 50 ||
			!/^((?!.*\.\.)[^.][a-zA-Z0-9._%+-]+[^.])@[^.]+(\.[^.]+)+$/.test(data.email) ||
			// 检查密码是否符合规定
			data.password.length < 5 ||
			data.password.length > 50 ||
			!/^[0-9a-zA-Z\x21-\x2F\x3A-\x40\x5B-\x60\x7B-\x7E]*$/.test(data.password) ||
			// 检查昵称是否符合规定
			data.nickname.length < 1 ||
			data.nickname.length > 30
		) return res.status(403).json({ status: 'FAIL', message: '您似乎使用了违规的方式进行注册，请勿直接调用接口，并按照页面指引进行操作' });

		// 对电子邮箱执行小写字母转换
		data.email = data.email.toLowerCase();

		// 查询该电子邮箱是否已存在
		let query = 'SELECT * FROM icedminilemon_user.user WHERE email = ?';
		let [result] = await database.query(query, data.email);

		if (
			result.length != 0
		) return res.status(403).json({ status: 'FAIL', message: '您提供的电子邮箱已与其他账号绑定' });

		// 查询电子邮箱验证码
		query = 'SELECT code, chance, expire_timestamp FROM icedminilemon_user.email_verification WHERE email = ? AND \`usage\` = ?';
		[result] = await database.query(query, [data.email, verificationCodeUsage]);

		// 检查电子邮箱验证码是否存在
		if (result.length == 0) {
			return res.status(403).json({ status: 'REJECT-VER_CODE_NOT_FOUND', message: '您需要先申请获取电子邮箱验证码，然后再从您收到的电子邮件中取得电子邮箱验证码' });
		}

		// 检查电子邮箱验证码是否过期
		if (new Date(result[0].expire_timestamp) < new Date()) {
			query = `DELETE FROM icedminilemon_user.email_verification WHERE email = ? AND \`usage\` = ?`;
			await database.query(query, [data.email, verificationCodeUsage]);

			return res.status(403).json({ status: 'REJECT-VER_CODE_EXPIRED', message: '您先前申请的电子邮箱验证码已经过期，请申请新的电子邮箱验证码进行验证' });
		}

		// 检查电子邮箱验证码是否匹配
		if (result[0].code != data.verificationCode) {
			// 更新电子邮箱验证码剩余尝试机会次数
			if (result[0].chance > 1) {
				query = `UPDATE icedminilemon_user.email_verification SET chance = ${result[0].chance - 1} WHERE email = ? AND \`usage\` = ?`;
				await database.query(query, [data.email, verificationCodeUsage]);

				return res.status(403).json({ status: 'REJECT-VER_CODE_NOT_MATCH', message: `您提供的电子邮箱验证码不正确，请您再次确认后重试，您还剩余${result[0].chance - 1}次尝试机会` });
			} else {
				query = `DELETE FROM icedminilemon_user.email_verification WHERE email = ? AND \`usage\` = ?`;
				await database.query(query, [data.email, verificationCodeUsage]);

				return res.status(403).json({ status: 'REJECT-VER_CODE_NO_CHANCE', message: '由于尝试次数过多，当前电子邮箱验证码已失效，请申请新的电子邮箱验证码进行验证' });
			}
		}

		// 电子邮箱验证码检查通过，删除验证码
		query = `DELETE FROM icedminilemon_user.email_verification WHERE email = ? AND \`usage\` = ?`;
		await database.query(query, [data.email, verificationCodeUsage]);

		// 所有信息均通过检查，开始创建账号

		// 使用 bcrypt 算法对密码进行哈希加盐处理
		bcrypt.hash(data.password, 10, async function (error, hash) {
			if (error) {
				console.log(error);
			} else {
				// 设定注册时间
				const now = new Date().valueOf();

				// 生成账号唯一识别码，将账号数据写入数据库
				const accountId = identifier.generateIMLIdentifier();

				// 读取默认头像
				const defaultAvatarBuffer = fs.readFileSync('default-avatar.png');

				query = 'INSERT INTO icedminilemon_user.user (id, email, password, nickname, avatar, froze, ban, last_login_timestamp, register_timestamp) VALUES (?, ?, ?, ?, ?, ?, ?, FROM_UNIXTIME(? / 1000), FROM_UNIXTIME(? / 1000))';
				[result] = await database.query(query, [accountId, data.email, hash, data.nickname, defaultAvatarBuffer, false, false, now, now]);

				// 设定设备类型，生成设备唯一识别码，将设备数据写入数据库
				const userAgentHeader = req.headers['user-agent'];
				let deviceType = 'Unknown';
				if (/windows/i.test(userAgentHeader)) {
					deviceType = 'Windows';
				} else if (/iphone|ipad|ipod/i.test(userAgentHeader)) {
					deviceType = 'iOS';
				} else if (/mac/i.test(userAgentHeader)) {
					deviceType = 'MacOS';
				} else if (/android/i.test(userAgentHeader)) {
					deviceType = 'Android';
				} else if (/linux/i.test(userAgentHeader)) {
					deviceType = 'Linux';
				}

				let deviceId;
				if (data.device === null || data.device === undefined) {
					deviceId = identifier.generateIMLIdentifier();
				} else {
					deviceId = data.device;
				}

				query = 'INSERT INTO icedminilemon_user.device (id, user_id, type, trust_timestamp) VALUES (?, ?, ?, FROM_UNIXTIME(? / 1000))';
				[result] = await database.query(query, [deviceId, accountId, deviceType, now]);

				// 获取用户令牌有效期，生成用户令牌，将用户令牌数据写入数据库
				query = 'SELECT value FROM icedminilemon_global.setting WHERE \`option\` = "user_token_valid_duration"';
				[result] = await database.query(query);

				const tokenExpire = now + result[0].value * 1000;

				const tokenId = identifier.generateIMLIdentifier();

				query = 'INSERT INTO icedminilemon_user.token (id, user_id, device_id, create_timestamp, expire_timestamp) VALUES (?, ?, ?, FROM_UNIXTIME(? / 1000), FROM_UNIXTIME(? / 1000))';
				[result] = await database.query(query, [tokenId, accountId, deviceId, now, tokenExpire]);

				// 对返回的数据进行加密
				const encryptedData = encryption.encrypt(JSON.stringify({ status: 'SUCCESS', device: deviceId, token: tokenId }));

				return res.status(200).json(encryptedData);
			}
		});
	} catch (error) {
		console.log(error.message);
		return res.status(500).json({ status: 'ERROR', message: '服务端发生错误，请联系开发者检查问题' });
	}
};

// 登录
export async function login(req, res) {
	try {
		// 从请求体的 body 属性中获取请求携带的数据
		let data = req.body;
		// 对数据进行解密
		data = encryption.decrypt(data.encryptedData, data.encryptedSymKey);
		// 将数据从字符串形式还原为对象形式
		data = JSON.parse(data);

		if (
			// 检查是否存在空数据
			!data.email ||
			!data.password ||
			data.device === undefined ||
			data.verificationCode === undefined ||
			// 检查电子邮箱是否符合规定
			data.email.length === 0 ||
			data.email.length > 50 ||
			!/^((?!.*\.\.)[^.][a-zA-Z0-9._%+-]+[^.])@[^.]+(\.[^.]+)+$/.test(data.email) ||
			// 检查密码是否符合规定
			data.password.length < 5 ||
			data.password.length > 50 ||
			!/^[0-9a-zA-Z\x21-\x2F\x3A-\x40\x5B-\x60\x7B-\x7E]*$/.test(data.password)
		) return res.status(403).json({ status: 'FAIL', message: '您似乎使用了违规的方式进行登录，请勿直接调用接口，并按照页面指引进行操作' });

		// 对电子邮箱执行小写字母转换
		data.email = data.email.toLowerCase();

		// 查询该电子邮箱是否存在
		let query = 'SELECT * FROM icedminilemon_user.user WHERE email = ?';
		let [result] = await database.query(query, data.email);

		if (
			result.length == 0
		) return res.status(403).json({ status: 'FAIL', message: '您提供的电子邮箱未与任何账号绑定' });

		// 保存用户唯一识别码
		const accountId = result[0].id;

		// 检查该密码是否匹配
		bcrypt.compare(data.password, result[0].password, async (error, isMatch) => {
			if (error) {
				console.error(error);
				return res.status(500).json({ status: 'ERROR', message: '服务端发生错误，请联系开发者检查问题' });
			}

			if (!isMatch) {
				return res.status(403).json({ status: 'FAIL', message: '您提供的电子邮箱与密码不匹配' });
			}

			if (result[0].froze) {
				return res.status(403).json({ status: 'FAIL', message: '此账号已被冻结' });
			}

			if (result[0].ban) {
				return res.status(403).json({ status: 'FAIL', message: '此账号已被封禁' });
			}

			// 设定登录时间
			const now = new Date().valueOf();

			// 设定设备类型，生成设备唯一识别码，将设备数据写入数据库
			const userAgentHeader = req.headers['user-agent'];
			let deviceType = 'Unknown';
			if (/windows/i.test(userAgentHeader)) {
				deviceType = 'Windows';
			} else if (/iphone|ipad|ipod/i.test(userAgentHeader)) {
				deviceType = 'iOS';
			} else if (/mac/i.test(userAgentHeader)) {
				deviceType = 'MacOS';
			} else if (/android/i.test(userAgentHeader)) {
				deviceType = 'Android';
			} else if (/linux/i.test(userAgentHeader)) {
				deviceType = 'Linux';
			}

			let deviceId;
			if (
				data.device === null ||
				!/^IML-[0-9A-F]{11}(-[0-9A-F]{4}){4}$/.test(data.device)
			) {
				if (data.verificationCode.length === 0) {
					// 对返回的数据进行加密
					const encryptedData = encryption.encrypt(JSON.stringify({ status: 'HOLD' }));

					return res.status(200).json(encryptedData);
				}

				const verificationCodeUsage = 'login';

				query = 'SELECT code, chance, expire_timestamp FROM icedminilemon_user.email_verification WHERE email = ? AND \`usage\` = ?';
				[result] = await database.query(query, [data.email, verificationCodeUsage]);

				// 检查电子邮箱验证码是否存在
				if (result.length === 0) {
					return res.status(403).json({ status: 'REJECT-VER_CODE_NOT_FOUND', message: '您需要先申请获取电子邮箱验证码，然后再从您收到的电子邮件中取得电子邮箱验证码' });
				}

				// 检查电子邮箱验证码是否过期
				if (new Date(result[0].expire_timestamp) < new Date()) {
					query = `DELETE FROM icedminilemon_user.email_verification WHERE email = ? AND \`usage\` = ?`;
					await database.query(query, [data.email, verificationCodeUsage]);

					return res.status(403).json({ status: 'REJECT-VER_CODE_EXPIRED', message: '您先前申请的电子邮箱验证码已经过期，请申请新的电子邮箱验证码进行验证' });
				}

				// 检查电子邮箱验证码是否匹配
				if (result[0].code !== data.verificationCode) {
					// 更新电子邮箱验证码剩余尝试机会次数
					if (result[0].chance > 1) {
						query = `UPDATE icedminilemon_user.email_verification SET chance = ${result[0].chance - 1} WHERE email = ? AND \`usage\` = ?`;
						await database.query(query, [data.email, verificationCodeUsage]);

						return res.status(403).json({ status: 'REJECT-VER_CODE_NOT_MATCH', message: `您提供的电子邮箱验证码不正确，请您再次确认后重试，您还剩余${result[0].chance - 1}次尝试机会` });
					} else {
						query = `DELETE FROM icedminilemon_user.verification WHERE email = ? AND \`usage\` = ?`;
						await database.query(query, [data.email, verificationCodeUsage]);

						return res.status(403).json({ status: 'REJECT-VER_CODE_NO_CHANCE', message: '由于尝试次数过多，当前电子邮箱验证码已失效，请申请新的电子邮箱验证码进行验证' });
					}
				}

				// 电子邮箱验证码检查通过，删除验证码
				query = `DELETE FROM icedminilemon_user.email_verification WHERE email = ? AND \`usage\` = ?`;
				await database.query(query, [data.email, verificationCodeUsage]);

				// 生成新的设备信息并存入数据库
				deviceId = identifier.generateIMLIdentifier();

				query = 'INSERT INTO icedminilemon_user.device (id, user_id, type, trust_timestamp) VALUES (?, ?, ?, FROM_UNIXTIME(? / 1000))';
				[result] = await database.query(query, [deviceId, accountId, deviceType, now]);
			} else {
				deviceId = data.device;

				query = 'SELECT * FROM icedminilemon_user.device WHERE id = ? AND user_id = ?';
				[result] = await database.query(query, [deviceId, accountId]);

				if (result.length === 0) {
					if (data.verificationCode.length === 0) {
						// 对返回的数据进行加密
						const encryptedData = encryption.encrypt(JSON.stringify({ status: 'HOLD' }));

						return res.status(200).json(encryptedData);
					}

					const verificationCodeUsage = 'login';

					query = 'SELECT code, chance, expire_timestamp FROM icedminilemon_user.email_verification WHERE email = ? AND \`usage\` = ?';
					[result] = await database.query(query, [data.email, verificationCodeUsage]);

					// 检查电子邮箱验证码是否存在
					if (result.length === 0) {
						return res.status(403).json({ status: 'REJECT-VER_CODE_NOT_FOUND', message: '您需要先申请获取电子邮箱验证码，然后再从您收到的电子邮件中取得电子邮箱验证码' });
					}

					// 检查电子邮箱验证码是否过期
					if (new Date(result[0].expire_timestamp) < new Date()) {
						query = `DELETE FROM icedminilemon_user.email_verification WHERE email = ? AND \`usage\` = ?`;
						await database.query(query, [data.email, verificationCodeUsage]);

						return res.status(403).json({ status: 'REJECT-VER_CODE_EXPIRED', message: '您先前申请的电子邮箱验证码已经过期，请申请新的电子邮箱验证码进行验证' });
					}

					// 检查电子邮箱验证码是否匹配
					if (result[0].code !== data.verificationCode) {
						// 更新电子邮箱验证码剩余尝试机会次数
						if (result[0].chance > 1) {
							query = `UPDATE icedminilemon_user.email_verification SET chance = ${result[0].chance - 1} WHERE email = ? AND \`usage\` = ?`;
							await database.query(query, [data.email, verificationCodeUsage]);

							return res.status(403).json({ status: 'REJECT-VER_CODE_NOT_MATCH', message: `您提供的电子邮箱验证码不正确，请您再次确认后重试，您还剩余${result[0].chance - 1}次尝试机会` });
						} else {
							query = `DELETE FROM icedminilemon_user.email_verification WHERE email = ? AND \`usage\` = ?`;
							await database.query(query, [data.email, verificationCodeUsage]);

							return res.status(403).json({ status: 'REJECT-VER_CODE_NO_CHANCE', message: '由于尝试次数过多，当前电子邮箱验证码已失效，请申请新的电子邮箱验证码进行验证' });
						}
					}

					// 电子邮箱验证码检查通过，删除验证码
					query = `DELETE FROM icedminilemon_user.email_verification WHERE email = ? AND \`usage\` = ?`;
					await database.query(query, [data.email, verificationCodeUsage]);

					query = 'INSERT INTO icedminilemon_user.device (id, user_id, type, trust_timestamp) VALUES (?, ?, ?, FROM_UNIXTIME(? / 1000))';
					[result] = await database.query(query, [deviceId, accountId, deviceType, now]);
				}
			}

			// 先清除当前设备上已有的该用户的用户令牌，然后获取用户令牌有效期，生成用户令牌，将用户令牌数据写入数据库
			query = 'DELETE FROM icedminilemon_user.token WHERE user_id = ? AND device_id = ?';
			[result] = await database.query(query, [accountId, deviceId]);

			query = 'SELECT value FROM icedminilemon_global.setting WHERE \`option\` = "user_token_valid_duration"';
			[result] = await database.query(query);

			const tokenExpire = now + result[0].value * 1000;

			const tokenId = identifier.generateIMLIdentifier();

			query = 'INSERT INTO icedminilemon_user.token (id, user_id, device_id, create_timestamp, expire_timestamp) VALUES (?, ?, ?, FROM_UNIXTIME(? / 1000), FROM_UNIXTIME(? / 1000))';
			[result] = await database.query(query, [tokenId, accountId, deviceId, now, tokenExpire]);

			// 记录最后登录时间数据
			query = 'UPDATE icedminilemon_user.user SET last_login_timestamp = FROM_UNIXTIME(? / 1000) WHERE id = ?';
			[result] = await database.query(query, [now, accountId]);

			// 对返回的数据进行加密
			const encryptedData = encryption.encrypt(JSON.stringify({ status: 'SUCCESS', device: deviceId, token: tokenId }));

			return res.status(200).json(encryptedData);
		});
	} catch (error) {
		console.log(error.message);
		return res.status(500).json({ status: 'ERROR', message: '服务端发生错误，请联系开发者检查问题' });
	}
};

// 重置
export async function reset(req, res) {
	try {
		// 从请求体的 body 属性中获取请求携带的数据
		let data = req.body;
		// 对数据进行解密
		data = encryption.decrypt(data.encryptedData, data.encryptedSymKey);
		// 将数据从字符串形式还原为对象形式
		data = JSON.parse(data);
		// 设定验证码用途
		const verificationCodeUsage = 'reset';

		if (
			// 检查是否存在空数据
			!data.email ||
			!data.password ||
			!data.verificationCode ||
			// 检查电子邮箱是否符合规定
			data.email.length === 0 ||
			data.email.length > 50 ||
			!/^((?!.*\.\.)[^.][a-zA-Z0-9._%+-]+[^.])@[^.]+(\.[^.]+)+$/.test(data.email) ||
			// 检查密码是否符合规定
			data.password.length < 5 ||
			data.password.length > 50 ||
			!/^[0-9a-zA-Z\x21-\x2F\x3A-\x40\x5B-\x60\x7B-\x7E]*$/.test(data.password)
		) return res.status(403).json({ status: 'FAIL', message: '您似乎使用了违规的方式进行重置，请勿直接调用接口，并按照页面指引进行操作' });

		// 对电子邮箱执行小写字母转换
		data.email = data.email.toLowerCase();

		// 查询该电子邮箱是否存在
		let query = 'SELECT * FROM icedminilemon_user.user WHERE email = ?';
		let [result] = await database.query(query, data.email);

		if (
			result.length == 0
		) return res.status(403).json({ status: 'FAIL', message: '您提供的电子邮箱未与任何账号绑定' });

		if (result[0].froze) {
			return res.status(403).json({ status: 'FAIL', message: '此账号已被冻结' });
		}

		if (result[0].ban) {
			return res.status(403).json({ status: 'FAIL', message: '此账号已被封禁' });
		}

		// 查询电子邮箱验证码
		query = 'SELECT code, chance, expire_timestamp FROM icedminilemon_user.email_verification WHERE email = ? AND \`usage\` = ?';
		[result] = await database.query(query, [data.email, verificationCodeUsage]);

		// 检查电子邮箱验证码是否存在
		if (result.length == 0) {
			return res.status(403).json({ status: 'REJECT-VER_CODE_NOT_FOUND', message: '您需要先申请获取电子邮箱验证码，然后再从您收到的电子邮件中取得电子邮箱验证码' });
		}

		// 检查电子邮箱验证码是否过期
		if (new Date(result[0].expire_timestamp) < new Date()) {
			query = `DELETE FROM icedminilemon_user.email_verification WHERE email = ? AND \`usage\` = ?`;
			await database.query(query, [data.email, verificationCodeUsage]);

			return res.status(403).json({ status: 'REJECT-VER_CODE_EXPIRED', message: '您先前申请的电子邮箱验证码已经过期，请申请新的电子邮箱验证码进行验证' });
		}

		// 检查电子邮箱验证码是否匹配
		if (result[0].code != data.verificationCode) {
			// 更新电子邮箱验证码剩余尝试机会次数
			if (result[0].chance > 1) {
				query = `UPDATE icedminilemon_user.email_verification SET chance = ${result[0].chance - 1} WHERE email = ? AND \`usage\` = ?`;
				await database.query(query, [data.email, verificationCodeUsage]);

				return res.status(403).json({ status: 'REJECT-VER_CODE_NOT_MATCH', message: `您提供的电子邮箱验证码不正确，请您再次确认后重试，您还剩余${result[0].chance - 1}次尝试机会` });
			} else {
				query = `DELETE FROM icedminilemon_user.email_verification WHERE email = ? AND \`usage\` = ?`;
				await database.query(query, [data.email, verificationCodeUsage]);

				return res.status(403).json({ status: 'REJECT-VER_CODE_NO_CHANCE', message: '由于尝试次数过多，当前电子邮箱验证码已失效，请申请新的电子邮箱验证码进行验证' });
			}
		}

		// 电子邮箱验证码检查通过，删除验证码
		query = `DELETE FROM icedminilemon_user.email_verification WHERE email = ? AND \`usage\` = ?`;
		await database.query(query, [data.email, verificationCodeUsage]);

		// 所有信息均通过检查，开始重置密码

		// 使用 bcrypt 算法对密码进行哈希加盐处理
		bcrypt.hash(data.password, 10, async function (error, hash) {
			if (error) {
				console.log(error);
			} else {
				// 将重置后的数据写入数据库
				query = `UPDATE icedminilemon_user.user SET password = ? WHERE email = ?`;
				[result] = await database.query(query, [hash, data.email]);

				// 对返回的数据进行加密
				const encryptedData = encryption.encrypt(JSON.stringify({ status: 'SUCCESS' }));

				return res.status(200).json(encryptedData);
			}
		});
	} catch (error) {
		console.log(error.message);
		return res.status(500).json({ status: 'ERROR', message: '服务端发生错误，请联系开发者检查问题' });
	}
};

// 申请获取电子邮箱验证码（注册账号）
export async function createRegisterVerificationCode(req, res) {
	try {
		// 从请求体的 body 属性中获取请求携带的数据
		let email = req.body.email;
		const nickname = req.body.nickname;
		// 设定验证码用途
		const verificationCodeUsage = 'register';

		if (
			// 检查是否提供了电子邮箱
			!email ||
			email.length === 0 ||
			email.length > 50 ||
			!/^((?!.*\.\.)[^.][a-zA-Z0-9._%+-]+[^.])@[^.]+(\.[^.]+)+$/.test(email)
		) return res.status(403).json({ status: 'FAIL', message: '您似乎使用了违规的方式进行申请，请勿直接调用接口，并按照页面指引进行操作' });

		// 对电子邮箱执行小写字母转换
		email = email.toLowerCase();

		// 检查该电子邮箱是否存在有效的验证码
		let query = 'SELECT * FROM icedminilemon_user.email_verification WHERE email = ? and \`usage\` = ?';
		let [result] = await database.query(query, [email, verificationCodeUsage]);

		if (result.length == 0) {
			// 如果电子邮箱验证码不存在，则先获取电子邮箱验证码的有效时限
			query = 'SELECT value AS duration FROM icedminilemon_global.setting WHERE \`option\` = "verification_code_valid_duration"';
			[result] = await database.query(query);
			// 设定生成时间和过期时间
			const create = new Date().valueOf();
			const expire = Number(result[0].duration) * 1000 + create;

			// 然后获取电子邮箱验证码限制申请持续时间
			query = 'SELECT value AS duration FROM icedminilemon_global.setting WHERE \`option\` = "verification_code_resend_duration"';
			[result] = await database.query(query);
			// 设定限制申请持续时间
			const sendable = create + Number(result[0].duration) * 1000;

			// 再获取电子邮箱验证码的最大尝试机会次数
			query = 'SELECT value AS chance FROM icedminilemon_global.setting WHERE \`option\` = "verification_code_chance"';
			[result] = await database.query(query);
			// 设定尝试机会次数
			const chance = Number(result[0].chance);

			// 生成新的电子邮箱验证码
			const code = identifier.generateVerificationCode();
			// 生成唯一识别码
			const id = identifier.generateIMLIdentifier();
			// 将电子邮箱验证码数据写入数据库
			query = 'INSERT INTO icedminilemon_user.email_verification (id, email, \`usage\`, code, chance, create_timestamp, sendable_timestamp, expire_timestamp) VALUE (?, ?, ?, ?, ?, FROM_UNIXTIME(? / 1000), FROM_UNIXTIME(? / 1000), FROM_UNIXTIME(? / 1000))';
			[result] = await database.query(query, [id, email, verificationCodeUsage, code, chance, create, sendable, expire]);

			// 发送电子邮箱验证码至目标电子邮箱
			mailbox.sendRegisterVerificationCode(email, nickname, code);

			return res.status(200).json({ status: 'SUCCESS', sendable: sendable, expire: expire });
		} else {
			// 如果电子邮箱验证码存在，则先获取已生成的电子邮箱验证码的剩余尝试机会次数与过期时间
			query = 'SELECT code, chance, sendable_timestamp, expire_timestamp FROM icedminilemon_user.email_verification WHERE email = ? AND \`usage\` = ?';
			[result] = await database.query(query, [email, verificationCodeUsage]);

			const currentCode = result[0].code;
			const currentChance = Number(result[0].chance);
			const currentSendable = new Date(result[0].sendable_timestamp).valueOf();
			const currentExpire = new Date(result[0].expire_timestamp).valueOf();
			const now = new Date().valueOf();

			// 检查电子邮箱验证码是否在限制申请时间内
			if (now <= currentSendable && now < currentExpire) {
				const duration = dateFormatter.convertDurationSToText(Math.trunc((Math.min(currentSendable, currentExpire) - now) / 1000));

				return res.status(403).json({ status: 'FAIL', message: `该电子邮箱已经申请过获取电子邮箱验证码，需要等待${duration}后才可以再次申请`, sendable: currentSendable, expire: currentExpire });
			}

			// 检查电子邮箱验证码是否还有剩余的尝试机会或是否过期
			if (currentChance > 0 && currentExpire > now) {
				// 还有剩余的尝试机会且未过期
				// 获取电子邮箱验证码限制申请持续时间
				query = 'SELECT value AS duration FROM icedminilemon_global.setting WHERE \`option\` = "verification_code_resend_duration"';
				[result] = await database.query(query);
				// 设定电子邮箱验证码限制申请时间
				const sendable = new Date().valueOf() + Number(result[0].duration) * 1000;

				// 更新电子邮箱验证码限制申请时间
				query = 'UPDATE icedminilemon_user.email_verification SET sendable_timestamp = FROM_UNIXTIME(? / 1000) WHERE email = ? AND \`usage\` = ?';
				[result] = await database.query(query, [sendable, email, verificationCodeUsage]);

				// 发送电子邮箱验证码至目标电子邮箱
				mailbox.sendRegisterVerificationCode(email, nickname, currentCode);

				return res.status(200).json({ status: 'SUCCESS', sendable: sendable, expire: currentExpire });
			} else {
				// 没有剩余的尝试机会或已过期
				// 获取电子邮箱验证码的有效时限
				query = 'SELECT value AS duration FROM icedminilemon_global.setting WHERE \`option\` = "verification_code_valid_duration"';
				[result] = await database.query(query);
				// 设定生成时间和过期时间
				const create = new Date().valueOf();
				const expire = create + Number(result[0].duration) * 1000;

				// 获取电子邮箱验证码限制申请持续时间
				query = 'SELECT value AS duration FROM icedminilemon_global.setting WHERE \`option\` = "verification_code_resend_duration"';
				[result] = await database.query(query);
				// 设定限制申请持续时间
				const sendable = create + Number(result[0].duration) * 1000;

				// 然后获取电子邮箱验证码的最大尝试机会次数
				query = 'SELECT value AS chance FROM icedminilemon_global.setting WHERE \`option\` = "verification_code_chance"';
				[result] = await database.query(query);
				// 设定尝试机会次数
				const chance = Number(result[0].chance);

				// 生成新的电子邮箱验证码
				const code = identifier.generateVerificationCode();
				// 将电子邮箱验证码数据写入数据库
				query = 'UPDATE icedminilemon_user.email_verification SET code = ?, chance = ?, create_timestamp = FROM_UNIXTIME(? / 1000), sendable_timestamp = FROM_UNIXTIME(? / 1000), expire_timestamp = FROM_UNIXTIME(? / 1000) WHERE email = ? AND \`usage\` = ?';
				[result] = await database.query(query, [code, chance, create, sendable, expire, email, verificationCodeUsage]);

				// 发送电子邮箱验证码至目标电子邮箱
				mailbox.sendRegisterVerificationCode(email, nickname, code);

				return res.status(200).json({ status: 'SUCCESS', sendable: sendable, expire: expire });
			}
		}
	} catch (error) {
		console.log(error.message);
		return res.status(500).json({ status: 'ERROR', message: '服务端发生错误，请联系开发者检查问题' });
	}
}

// 申请获取电子邮箱验证码（登录账号）
export async function createLoginVerificationCode(req, res) {
	try {
		// 从请求体的 body 属性中获取请求携带的数据
		let data = req.body;
		// 对数据进行解密
		data = encryption.decrypt(data.encryptedData, data.encryptedSymKey);
		// 将数据从字符串形式还原为对象形式
		data = JSON.parse(data);
		// 设定验证码用途
		const verificationCodeUsage = 'login';

		if (
			// 检查是否存在空栏位
			!data.email ||
			!data.password ||
			// 检查电子邮箱是否符合规定
			data.email.length === 0 ||
			data.email.length > 50 ||
			!/^((?!.*\.\.)[^.][a-zA-Z0-9._%+-]+[^.])@[^.]+(\.[^.]+)+$/.test(data.email) ||
			// 检查密码是否符合规定
			data.password.length < 5 ||
			data.password.length > 50 ||
			!/^[0-9a-zA-Z\x21-\x2F\x3A-\x40\x5B-\x60\x7B-\x7E]*$/.test(data.password)
		) return res.status(403).json({ status: 'FAIL', message: '您似乎使用了违规的方式进行申请，请勿直接调用接口，并按照页面指引进行操作' });

		// 对电子邮箱执行小写字母转换
		data.email = data.email.toLowerCase();

		// 查询该电子邮箱是否存在
		let query = 'SELECT * FROM icedminilemon_user.user WHERE email = ?';
		let [result] = await database.query(query, data.email);

		if (
			result.length == 0
		) return res.status(403).json({ status: 'FAIL', message: '您提供的电子邮箱未与任何账号绑定' });

		// 保存用户唯一识别码
		const nickname = result[0].nickname;

		// 检查该密码是否匹配
		bcrypt.compare(data.password, result[0].password, async (error, isMatch) => {
			if (error) {
				console.error(error);
				return res.status(500).json({ status: 'ERROR', message: '服务端发生错误，请联系开发者检查问题' });
			}

			if (!isMatch) {
				return res.status(403).json({ status: 'FAIL', message: '您提供的电子邮箱与密码不匹配' });
			}

			// 检查该电子邮箱是否存在有效的验证码
			query = 'SELECT * FROM icedminilemon_user.email_verification WHERE email = ? and \`usage\` = ?';
			[result] = await database.query(query, [data.email, verificationCodeUsage]);

			if (result.length == 0) {
				// 如果电子邮箱验证码不存在，则先获取电子邮箱验证码的有效时限
				query = 'SELECT value AS duration FROM icedminilemon_global.setting WHERE \`option\` = "verification_code_valid_duration"';
				[result] = await database.query(query);
				// 设定生成时间和过期时间
				const create = new Date().valueOf();
				const expire = Number(result[0].duration) * 1000 + create;

				// 然后获取电子邮箱验证码限制申请持续时间
				query = 'SELECT value AS duration FROM icedminilemon_global.setting WHERE \`option\` = "verification_code_resend_duration"';
				[result] = await database.query(query);
				// 设定限制申请持续时间
				const sendable = create + Number(result[0].duration) * 1000;

				// 再获取电子邮箱验证码的最大尝试机会次数
				query = 'SELECT value AS chance FROM icedminilemon_global.setting WHERE \`option\` = "verification_code_chance"';
				[result] = await database.query(query);
				// 设定尝试机会次数
				const chance = Number(result[0].chance);

				// 生成新的电子邮箱验证码
				const code = identifier.generateVerificationCode();
				// 生成唯一识别码
				const id = identifier.generateIMLIdentifier();
				// 将电子邮箱验证码数据写入数据库
				query = 'INSERT INTO icedminilemon_user.email_verification (id, email, \`usage\`, code, chance, create_timestamp, sendable_timestamp, expire_timestamp) VALUE (?, ?, ?, ?, ?, FROM_UNIXTIME(? / 1000), FROM_UNIXTIME(? / 1000), FROM_UNIXTIME(? / 1000))';
				[result] = await database.query(query, [id, data.email, verificationCodeUsage, code, chance, create, sendable, expire]);

				// 发送电子邮箱验证码至目标电子邮箱
				mailbox.sendLoginVerificationCode(data.email, nickname, code);

				return res.status(200).json({ status: 'SUCCESS', sendable: sendable, expire: expire });
			} else {
				// 如果电子邮箱验证码存在，则先获取已生成的电子邮箱验证码的剩余尝试机会次数与过期时间
				query = 'SELECT code, chance, sendable_timestamp, expire_timestamp FROM icedminilemon_user.email_verification WHERE email = ? AND \`usage\` = ?';
				[result] = await database.query(query, [data.email, verificationCodeUsage]);

				const currentCode = result[0].code;
				const currentChance = Number(result[0].chance);
				const currentSendable = new Date(result[0].sendable_timestamp).valueOf();
				const currentExpire = new Date(result[0].expire_timestamp).valueOf();
				const now = new Date().valueOf();

				// 检查电子邮箱验证码是否在限制申请时间内
				if (now <= currentSendable && now < currentExpire) {
					const duration = dateFormatter.convertDurationSToText(Math.trunc((Math.min(currentSendable, currentExpire) - now) / 1000));

					return res.status(403).json({ status: 'FAIL', message: `该电子邮箱已经申请过获取电子邮箱验证码，需要等待${duration}后才可以再次申请`, sendable: currentSendable, expire: currentExpire });
				}

				// 检查电子邮箱验证码是否还有剩余的尝试机会或是否过期
				if (currentChance > 0 && currentExpire > now) {
					// 还有剩余的尝试机会且未过期
					// 获取电子邮箱验证码限制申请持续时间
					query = 'SELECT value AS duration FROM icedminilemon_global.setting WHERE \`option\` = "verification_code_resend_duration"';
					[result] = await database.query(query);
					// 设定电子邮箱验证码限制申请时间
					const sendable = new Date().valueOf() + Number(result[0].duration) * 1000;

					// 更新电子邮箱验证码限制申请时间
					query = 'UPDATE icedminilemon_user.email_verification SET sendable_timestamp = FROM_UNIXTIME(? / 1000) WHERE email = ? AND \`usage\` = ?';
					[result] = await database.query(query, [sendable, data.email, verificationCodeUsage]);

					// 发送电子邮箱验证码至目标电子邮箱
					mailbox.sendLoginVerificationCode(data.email, nickname, currentCode);

					return res.status(200).json({ status: 'SUCCESS', sendable: sendable, expire: currentExpire });
				} else {
					// 没有剩余的尝试机会或已过期
					// 获取电子邮箱验证码的有效时限
					query = 'SELECT value AS duration FROM icedminilemon_global.setting WHERE \`option\` = "verification_code_valid_duration"';
					[result] = await database.query(query);
					// 设定生成时间和过期时间
					const create = new Date().valueOf();
					const expire = create + Number(result[0].duration) * 1000;

					// 获取电子邮箱验证码限制申请持续时间
					query = 'SELECT value AS duration FROM icedminilemon_global.setting WHERE \`option\` = "verification_code_resend_duration"';
					[result] = await database.query(query);
					// 设定限制申请持续时间
					const sendable = create + Number(result[0].duration) * 1000;

					// 然后获取电子邮箱验证码的最大尝试机会次数
					query = 'SELECT value AS chance FROM icedminilemon_global.setting WHERE \`option\` = "verification_code_chance"';
					[result] = await database.query(query);
					// 设定尝试机会次数
					const chance = Number(result[0].chance);

					// 生成新的电子邮箱验证码
					const code = identifier.generateVerificationCode();
					// 将电子邮箱验证码数据写入数据库
					query = 'UPDATE icedminilemon_user.email_verification SET code = ?, chance = ?, create_timestamp = FROM_UNIXTIME(? / 1000), sendable_timestamp = FROM_UNIXTIME(? / 1000), expire_timestamp = FROM_UNIXTIME(? / 1000) WHERE email = ? AND \`usage\` = ?';
					[result] = await database.query(query, [code, chance, create, sendable, expire, data.email, verificationCodeUsage]);

					// 发送电子邮箱验证码至目标电子邮箱
					mailbox.sendLoginVerificationCode(data.email, nickname, code);

					return res.status(200).json({ status: 'SUCCESS', sendable: sendable, expire: expire });
				}
			}
		});
	} catch (error) {
		console.log(error.message);
		return res.status(500).json({ status: 'ERROR', message: '服务端发生错误，请联系开发者检查问题' });
	}
}

// 申请获取电子邮箱验证码（重置密码）
export async function createResetVerificationCode(req, res) {
	try {
		// 从请求体的 body 属性中获取请求携带的数据
		let email = req.body.email;
		// 设定验证码用途
		const verificationCodeUsage = 'reset';

		if (
			// 检查是否提供了电子邮箱
			!email ||
			email.length === 0 ||
			email.length > 50 ||
			!/^((?!.*\.\.)[^.][a-zA-Z0-9._%+-]+[^.])@[^.]+(\.[^.]+)+$/.test(email)
		) return res.status(403).json({ status: 'FAIL', message: '您似乎使用了违规的方式进行申请，请勿直接调用接口，并按照页面指引进行操作' });

		// 对电子邮箱执行小写字母转换
		email = email.toLowerCase();

		// 查询该电子邮箱是否存在
		let query = 'SELECT * FROM icedminilemon_user.user WHERE email = ?';
		let [result] = await database.query(query, email);

		if (
			result.length == 0
		) return res.status(403).json({ status: 'FAIL', message: '您提供的电子邮箱未与任何账号绑定' });

		// 保存用户的名称
		const nickname = result[0].nickname;

		// 检查该电子邮箱是否存在有效的验证码
		query = 'SELECT * FROM icedminilemon_user.email_verification WHERE email = ? and \`usage\` = ?';
		[result] = await database.query(query, [email, verificationCodeUsage]);

		if (result.length == 0) {
			// 如果电子邮箱验证码不存在，则先获取电子邮箱验证码的有效时限
			query = 'SELECT value AS duration FROM icedminilemon_global.setting WHERE \`option\` = "verification_code_valid_duration"';
			[result] = await database.query(query);
			// 设定生成时间和过期时间
			const create = new Date().valueOf();
			const expire = Number(result[0].duration) * 1000 + create;

			// 然后获取电子邮箱验证码限制申请持续时间
			query = 'SELECT value AS duration FROM icedminilemon_global.setting WHERE \`option\` = "verification_code_resend_duration"';
			[result] = await database.query(query);
			// 设定限制申请持续时间
			const sendable = create + Number(result[0].duration) * 1000;

			// 再获取电子邮箱验证码的最大尝试机会次数
			query = 'SELECT value AS chance FROM icedminilemon_global.setting WHERE \`option\` = "verification_code_chance"';
			[result] = await database.query(query);
			// 设定尝试机会次数
			const chance = Number(result[0].chance);

			// 生成新的电子邮箱验证码
			const code = identifier.generateVerificationCode();
			// 生成唯一识别码
			const id = identifier.generateIMLIdentifier();
			// 将电子邮箱验证码数据写入数据库
			query = 'INSERT INTO icedminilemon_user.email_verification (id, email, \`usage\`, code, chance, create_timestamp, sendable_timestamp, expire_timestamp) VALUE (?, ?, ?, ?, ?, FROM_UNIXTIME(? / 1000), FROM_UNIXTIME(? / 1000), FROM_UNIXTIME(? / 1000))';
			[result] = await database.query(query, [id, email, verificationCodeUsage, code, chance, create, sendable, expire]);

			// 发送电子邮箱验证码至目标电子邮箱
			mailbox.sendResetVerificationCode(email, nickname, code);

			return res.status(200).json({ status: 'SUCCESS', sendable: sendable, expire: expire });
		} else {
			// 如果电子邮箱验证码存在，则先获取已生成的电子邮箱验证码的剩余尝试机会次数与过期时间
			query = 'SELECT code, chance, sendable_timestamp, expire_timestamp FROM icedminilemon_user.email_verification WHERE email = ? AND \`usage\` = ?';
			[result] = await database.query(query, [email, verificationCodeUsage]);

			const currentCode = result[0].code;
			const currentChance = Number(result[0].chance);
			const currentSendable = new Date(result[0].sendable_timestamp).valueOf();
			const currentExpire = new Date(result[0].expire_timestamp).valueOf();
			const now = new Date().valueOf();

			// 检查电子邮箱验证码是否在限制申请时间内
			if (now <= currentSendable && now < currentExpire) {
				const duration = dateFormatter.convertDurationSToText(Math.trunc((Math.min(currentSendable, currentExpire) - now) / 1000));

				return res.status(403).json({ status: 'FAIL', message: `该电子邮箱已经申请过获取电子邮箱验证码，需要等待${duration}后才可以再次申请`, sendable: currentSendable, expire: currentExpire });
			}

			// 检查电子邮箱验证码是否还有剩余的尝试机会或是否过期
			if (currentChance > 0 && currentExpire > now) {
				// 还有剩余的尝试机会且未过期
				// 获取电子邮箱验证码限制申请持续时间
				query = 'SELECT value AS duration FROM icedminilemon_global.setting WHERE \`option\` = "verification_code_resend_duration"';
				[result] = await database.query(query);
				// 设定电子邮箱验证码限制申请时间
				const sendable = new Date().valueOf() + Number(result[0].duration) * 1000;

				// 更新电子邮箱验证码限制申请时间
				query = 'UPDATE icedminilemon_user.email_verification SET sendable_timestamp = FROM_UNIXTIME(? / 1000) WHERE email = ? AND \`usage\` = ?';
				[result] = await database.query(query, [sendable, email, verificationCodeUsage]);

				// 发送电子邮箱验证码至目标电子邮箱
				mailbox.sendResetVerificationCode(email, nickname, currentCode);

				return res.status(200).json({ status: 'SUCCESS', sendable: sendable, expire: currentExpire });
			} else {
				// 没有剩余的尝试机会或已过期
				// 获取电子邮箱验证码的有效时限
				query = 'SELECT value AS duration FROM icedminilemon_global.setting WHERE \`option\` = "verification_code_valid_duration"';
				[result] = await database.query(query);
				// 设定生成时间和过期时间
				const create = new Date().valueOf();
				const expire = create + Number(result[0].duration) * 1000;

				// 获取电子邮箱验证码限制申请持续时间
				query = 'SELECT value AS duration FROM icedminilemon_global.setting WHERE \`option\` = "verification_code_resend_duration"';
				[result] = await database.query(query);
				// 设定限制申请持续时间
				const sendable = create + Number(result[0].duration) * 1000;

				// 然后获取电子邮箱验证码的最大尝试机会次数
				query = 'SELECT value AS chance FROM icedminilemon_global.setting WHERE \`option\` = "verification_code_chance"';
				[result] = await database.query(query);
				// 设定尝试机会次数
				const chance = Number(result[0].chance);

				// 生成新的电子邮箱验证码
				const code = identifier.generateVerificationCode();
				// 将电子邮箱验证码数据写入数据库
				query = 'UPDATE icedminilemon_user.email_verification SET code = ?, chance = ?, create_timestamp = FROM_UNIXTIME(? / 1000), sendable_timestamp = FROM_UNIXTIME(? / 1000), expire_timestamp = FROM_UNIXTIME(? / 1000) WHERE email = ? AND \`usage\` = ?';
				[result] = await database.query(query, [code, chance, create, sendable, expire, email, verificationCodeUsage]);

				// 发送电子邮箱验证码至目标电子邮箱
				mailbox.sendResetVerificationCode(email, nickname, code);

				return res.status(200).json({ status: 'SUCCESS', sendable: sendable, expire: expire });
			}
		}
	} catch (error) {
		console.log(error.message);
		return res.status(500).json({ status: 'ERROR', message: '服务端发生错误，请联系开发者检查问题' });
	}
}

// 请求检查电子邮箱是否已被绑定
export async function checkEmailAddressExistence(req, res) {
	try {
		// 从请求体的 body 属性中获取请求携带的数据
		let email = req.body.email;

		if (
			// 检查是否提供了电子邮箱
			!email ||
			email.length === 0 ||
			email.length > 50 ||
			!/^((?!.*\.\.)[^.][a-zA-Z0-9._%+-]+[^.])@[^.]+(\.[^.]+)+$/.test(email)
		) return res.status(403).json({ status: 'FAIL', message: '您似乎使用了违规的方式进行请求，请勿直接调用接口，并按照页面指引进行操作' });

		// 对电子邮箱执行小写字母转换
		email = email.toLowerCase();

		// 检查该电子邮箱是否已被绑定
		let query = 'SELECT * FROM icedminilemon_user.user WHERE email = ?';
		let [result] = await database.query(query, email);

		if (result.length !== 0) {
			return res.status(200).json({ status: 'SUCCESS', existence: true });
		}

		return res.status(200).json({ status: 'SUCCESS', existence: false });
	} catch (error) {
		console.log(error.message);
		return res.status(500).json({ status: 'ERROR', message: '服务端发生错误，请联系开发者检查问题' });
	}
}

// 验证用户令牌与设备的有效性
export async function checkUserTokenValidity(req, res) {
	try {
		// 从请求体的 body 属性中获取请求携带的数据
		let data = req.body;
		// 对数据进行解密
		data = encryption.decrypt(data.encryptedData, data.encryptedSymKey);
		// 将数据从字符串形式还原为对象形式
		data = JSON.parse(data);

		if (
			// 检查是否提供了用户令牌与设备识别符
			!data.token ||
			!data.device
		) return res.status(403).json({ status: 'FAIL', message: '您没有提供足够的数据进行请求' });

		// 检查该用户令牌与设备识别符是否存在且正确
		let query = 'SELECT user_id FROM icedminilemon_user.token WHERE id = ? AND device_id = ?';
		let [result] = await database.query(query, [data.token, data.device]);

		if (result.length === 0) {
			return res.status(200).json({ status: 'SUCCESS', isValid: false });
		}

		const userId = result[0].user_id;

		query = 'SELECT * FROM icedminilemon_user.user WHERE id = ?';
		[result] = await database.query(query, [userId]);

		return res.status(200).json({ status: 'SUCCESS', isValid: true, userData: result[0] });
	} catch (error) {
		console.log(error.message);
		return res.status(500).json({ status: 'ERROR', message: '服务端发生错误，请联系开发者检查问题' });
	}
}