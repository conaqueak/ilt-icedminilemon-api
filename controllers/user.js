import fs from 'fs';
import bcrypt from 'bcrypt';
import createDatabasePool from '../utils/database.js';
import * as encryption from '../utils/encryption.js';
import * as identifier from '../utils/identifier.js';
import dataValidation from '../utils/dataValidation.js';

const database = createDatabasePool();

// 获取用户信任设备信息
export async function getDeviceList(req, res) {
	try {
		// 从请求体的 body 属性中获取请求携带的数据
		let data = req.body;
		// 对数据进行解密
		data = encryption.decrypt(data.encryptedData, data.encryptedSymKey);
		// 将数据从字符串形式还原为对象形式
		data = JSON.parse(data);

		if (
			// 检查是否提供了用户令牌
			!data.token
		) return res.status(403).json({ status: 'FAIL', message: '您需要提供用户令牌以访问此接口。' });

		// 查询该用户令牌是否存在
		let query = 'SELECT user_id FROM icedminilemon_user.token WHERE id = ?';
		let [result] = await database.query(query, [data.token]);

		if (
			result.length === 0
		) return res.status(403).json({ status: 'FAIL', message: '您提供的用户令牌不存在或已失效。' });

		query = 'SELECT id, type, trust_timestamp FROM icedminilemon_user.device WHERE user_id = ?';
		[result] = await database.query(query, [result[0].user_id]);

		// 对返回的数据进行加密
		const encryptedData = encryption.encrypt(JSON.stringify({ status: 'SUCCESS', deviceList: result }));

		return res.status(200).json(encryptedData);
	} catch (error) {
		console.log(error.message);
		return res.status(500).json({ status: 'ERROR', message: '服务端发生错误，请联系开发者检查问题' });
	}
};

// 移除用户指定的信任设备
export async function removeDevice(req, res) {
	try {
		// 从请求体的 body 属性中获取请求携带的数据
		let data = req.body;
		// 对数据进行解密
		data = encryption.decrypt(data.encryptedData, data.encryptedSymKey);
		// 将数据从字符串形式还原为对象形式
		data = JSON.parse(data);

		if (
			// 检查是否提供了用户令牌
			!data.token
		) return res.status(403).json({ status: 'FAIL', message: '您需要提供用户令牌以访问此接口。' });

		if (
			// 检查是否提供了待移除的设备列表
			!data.removeDeviceList ||
			!Array.isArray(data.removeDeviceList)
		) return res.status(403).json({ status: 'FAIL', message: '您需要提供待移除的设备列表。' });

		// 查询该用户令牌是否存在
		let query = 'SELECT user_id FROM icedminilemon_user.token WHERE id = ?';
		let [result] = await database.query(query, [data.token]);

		if (
			result.length === 0
		) return res.status(403).json({ status: 'FAIL', message: '您提供的用户令牌不存在或已失效。' });

		let multipleLineQuery = '';
		let multipleLinePlaceholder = [];
		data.removeDeviceList.map((device, _) => {
			multipleLineQuery += `DELETE FROM icedminilemon_user.device WHERE user_id = ? AND id = ?;\n`;
			multipleLinePlaceholder.push(result[0].user_id, device);
		});

		query = multipleLineQuery;
		[result] = await database.query(query, multipleLinePlaceholder);

		return res.status(200).json({ status: 'SUCCESS' });
	} catch (error) {
		console.log(error.message);
		return res.status(500).json({ status: 'ERROR', message: '服务端发生错误，请联系开发者检查问题' });
	}
};

// 获取用户令牌信息
export async function getTokenList(req, res) {
	try {
		// 从请求体的 body 属性中获取请求携带的数据
		let data = req.body;
		// 对数据进行解密
		data = encryption.decrypt(data.encryptedData, data.encryptedSymKey);
		// 将数据从字符串形式还原为对象形式
		data = JSON.parse(data);

		if (
			// 检查是否提供了用户令牌
			!data.token
		) return res.status(403).json({ status: 'FAIL', message: '您需要提供用户令牌以访问此接口。' });

		// 查询该用户令牌是否存在
		let query = 'SELECT user_id FROM icedminilemon_user.token WHERE id = ?';
		let [result] = await database.query(query, [data.token]);

		if (
			result.length === 0
		) return res.status(403).json({ status: 'FAIL', message: '您提供的用户令牌不存在或已失效。' });

		query = 'SELECT id, user_id, create_timestamp FROM icedminilemon_user.token WHERE user_id = ?';
		[result] = await database.query(query, [result[0].user_id]);

		// 对返回的数据进行加密
		const encryptedData = encryption.encrypt(JSON.stringify({ status: 'SUCCESS', tokenList: result }));

		return res.status(200).json(encryptedData);
	} catch (error) {
		console.log(error.message);
		return res.status(500).json({ status: 'ERROR', message: '服务端发生错误，请联系开发者检查问题' });
	}
};

// 移除用户指定的令牌
export async function removeToken(req, res) {
	try {
		// 从请求体的 body 属性中获取请求携带的数据
		let data = req.body;
		// 对数据进行解密
		data = encryption.decrypt(data.encryptedData, data.encryptedSymKey);
		// 将数据从字符串形式还原为对象形式
		data = JSON.parse(data);

		if (
			// 检查是否提供了用户令牌
			!data.token
		) return res.status(403).json({ status: 'FAIL', message: '您需要提供用户令牌以访问此接口。' });

		if (
			// 检查是否提供了待移除的令牌列表
			!data.removeTokenList ||
			!Array.isArray(data.removeTokenList)
		) return res.status(403).json({ status: 'FAIL', message: '您需要提供待移除的令牌列表。' });

		// 查询该用户令牌是否存在
		let query = 'SELECT user_id FROM icedminilemon_user.token WHERE id = ?';
		let [result] = await database.query(query, [data.token]);

		if (
			result.length === 0
		) return res.status(403).json({ status: 'FAIL', message: '您提供的用户令牌不存在或已失效。' });

		let multipleLineQuery = '';
		let multipleLinePlaceholder = [];
		data.removeTokenList.map((token, _) => {
			multipleLineQuery += `DELETE FROM icedminilemon_user.token WHERE user_id = ? AND id = ?;\n`;
			multipleLinePlaceholder.push(result[0].user_id, token);
		});

		query = multipleLineQuery;
		[result] = await database.query(query, multipleLinePlaceholder);

		return res.status(200).json({ status: 'SUCCESS' });
	} catch (error) {
		console.log(error.message);
		return res.status(500).json({ status: 'ERROR', message: '服务端发生错误，请联系开发者检查问题' });
	}
};

// 上传用户头像
export async function uploadAvatar(req, res) {
	try {
		// 从请求体的 body 属性中获取请求携带的数据
		let data = req.body;
		// 对数据进行解密
		data = encryption.decrypt(data.encryptedData, data.encryptedSymKey);
		// 将数据从字符串形式还原为对象形式
		data = JSON.parse(data);

		if (
			// 检查是否提供了用户令牌
			!data.token
		) return res.status(403).json({ status: 'FAIL', message: '您需要提供用户令牌以访问此接口。' });

		if (
			// 检查是否提供了上传的头像
			!data.avatar
		) return res.status(403).json({ status: 'FAIL', message: '您需要提供上传的头像。' });

		// 查询该用户令牌是否存在
		let query = 'SELECT user_id FROM icedminilemon_user.token WHERE id = ?';
		let [result] = await database.query(query, [data.token]);

		if (
			result.length === 0
		) return res.status(403).json({ status: 'FAIL', message: '您提供的用户令牌不存在或已失效。' });

		// 提取头像文件的base64数据并转换为Buffer
		const avatarBuffer = Buffer.from(data.avatar.replace(/^data:.+;base64,/, ''), 'base64');

		// 从数据库中更改用户头像
		query = `UPDATE icedminilemon_user.user SET avatar = ? WHERE id = ?`;
		await database.query(query, [avatarBuffer, result[0].user_id]);

		return res.status(200).json({ status: 'SUCCESS' });
	} catch (error) {
		console.log(error.message);
		return res.status(500).json({ status: 'ERROR', message: '服务端发生错误，请联系开发者检查问题' });
	}
};

// 创建用户（需要权限）
export async function createUser(req, res) {
	try {
		// 请求体需要包含：请求者用户令牌token、用户绑定的电子邮箱地址email、用户认证密码password、用户名称nickname、用户头像avatar、用户冻结状态froze、用户封禁状态ban
		// 此接口暂时未实现鉴权。

		// 从请求体的 body 属性中获取请求携带的数据
		let data = req.body;
		// 对数据进行解密
		data = encryption.decrypt(data.encryptedData, data.encryptedSymKey);
		// 将数据从字符串形式还原为对象形式
		data = JSON.parse(data);

		// 设定创建时间
		const now = new Date().valueOf();

		// 生成账号唯一识别码，将账号数据写入数据库
		const accountId = identifier.generateIMLIdentifier();

		// 使用 bcrypt 算法对密码进行哈希加盐处理
		const password = await bcrypt.hash(data.password, 10);

		let avatarBuffer;
		if (data.avatar) {
			// 如果提供了头像，则提取头像文件的base64数据并转换为Buffer
			avatarBuffer = Buffer.from(data.avatar.replace(/^data:.+;base64,/, ''), 'base64');
		} else {
			// 如果没有提供头像，则读取默认头像
			avatarBuffer = fs.readFileSync('default-avatar.png');
		}

		// 将用户数据插入至数据库中
		let query = `INSERT INTO icedminilemon_user.user (id, email, password, nickname, avatar, froze, ban, register_timestamp) VALUES (?, ?, ?, ?, ?, ?, ?, FROM_UNIXTIME(? / 1000))`;
		await database.query(query, [accountId, data.email, password, data.nickname, avatarBuffer, data.froze, data.ban, now]);

		return res.status(200).json({ status: 'SUCCESS' });
	} catch (error) {
		console.log(error);
		return res.status(500).json({ status: 'ERROR', message: '服务端发生错误，请联系开发者检查问题' });
	}
};

// 获取用户列表（需要权限）
export async function getUserList(req, res) {
	try {
		// 请求体需要包含：请求者用户令牌token
		// 此接口暂时未实现鉴权。

		// // 从请求体的 body 属性中获取请求携带的数据
		// let data = req.body;
		// // 对数据进行解密
		// data = encryption.decrypt(data.encryptedData, data.encryptedSymKey);
		// // 将数据从字符串形式还原为对象形式
		// data = JSON.parse(data);

		// 获取用户列表
		let query = 'SELECT * FROM icedminilemon_user.user';
		let [result] = await database.query(query);

		// 对返回的数据进行加密
		const encryptedData = encryption.encrypt(JSON.stringify({ status: 'SUCCESS', userList: result }));

		return res.status(200).json(encryptedData);
	} catch (error) {
		console.log(error.message);
		return res.status(500).json({ status: 'ERROR', message: '服务端发生错误，请联系开发者检查问题' });
	}
};

// 删除指定用户（需要权限）
export async function deleteUser(req, res) {
	try {
		// 请求体需要包含：请求者用户令牌token、目标用户标识符id
		// 此接口暂时未实现鉴权。

		// 从请求体的 body 属性中获取请求携带的数据
		let data = req.body;
		// 对数据进行解密
		data = encryption.decrypt(data.encryptedData, data.encryptedSymKey);
		// 将数据从字符串形式还原为对象形式
		data = JSON.parse(data);

		// 将用户数据从数据库中删除
		let query = `DELETE FROM icedminilemon_user.user WHERE id = ?;
		DELETE FROM icedminilemon_user.device WHERE user_id = ?;
		DELETE FROM icedminilemon_user.token WHERE user_id = ?;`;
		await database.query(query, Array(3).fill(data.id));

		return res.status(200).json({ status: 'SUCCESS' });
	} catch (error) {
		console.log(error);
		return res.status(500).json({ status: 'ERROR', message: '服务端发生错误，请联系开发者检查问题' });
	}
};

// 更改指定用户的信息（需要权限）
export async function updateUser(req, res) {
	try {
		// 请求体需要包含：请求者用户令牌token、目标用户标识符id、用户绑定的新电子邮箱地址email、用户的新认证密码password、用户的新名称nickname、用户的新头像avatar、用户的新冻结状态froze、用户的新封禁状态ban
		// 此接口暂时未实现鉴权。

		// 从请求体的 body 属性中获取请求携带的数据
		let data = req.body;
		// 对数据进行解密
		data = encryption.decrypt(data.encryptedData, data.encryptedSymKey);
		// 将数据从字符串形式还原为对象形式
		data = JSON.parse(data);

		if (
			// 检查是否提供了目标用户标识符
			!dataValidation(data.id)
		) return res.status(403).json({ status: 'FAIL', message: '您需要提供执行更改操作的目标用户标识符。' });

		if (
			// 检查是否没有提供任何更改内容
			!(
				dataValidation(data.email) ||
				dataValidation(data.password) ||
				dataValidation(data.nickname) ||
				dataValidation(data.avatar) ||
				dataValidation(data.froze) ||
				dataValidation(data.ban)
			)
		) return res.status(403).json({ status: 'FAIL', message: '您需要提供执行的更改操作。' });

		// 逐个检查提供的更改内容是否符合格式要求
		if (dataValidation(data.email)) {
			if (
				data.email.length > 50 ||
				!/^((?!.*\.\.)[^.][a-zA-Z0-9._%+-]+[^.])@[^.]+(\.[^.]+)+$/.test(data.email)
			) return res.status(403).json({ status: 'FAIL', message: '您所提供的电子邮箱地址不符合格式要求。' });
		}

		if (dataValidation(data.password)) {
			if (
				data.password.length < 5 ||
				data.password.length > 50 ||
				!/^[0-9a-zA-Z\x21-\x2F\x3A-\x40\x5B-\x60\x7B-\x7E]*$/.test(data.password)
			) return res.status(403).json({ status: 'FAIL', message: '您所提供的认证密码不符合格式要求。' });
		}

		if (dataValidation(data.nickname)) {
			if (
				data.nickname.length < 1 ||
				data.nickname.length > 30
			) return res.status(403).json({ status: 'FAIL', message: '您所提供的名称不符合格式要求。' });
		}

		if (dataValidation(data.froze)) {
			if (
				typeof data.froze !== 'boolean'
			) return res.status(403).json({ status: 'FAIL', message: '您所提供的冻结状态不符合格式要求。' });
		}

		if (dataValidation(data.ban)) {
			if (
				typeof data.ban !== 'boolean'
			) return res.status(403).json({ status: 'FAIL', message: '您所提供的封禁状态不符合格式要求。' });
		}

		// 组合查询语句的列名
		let queryColumn = [];
		if (dataValidation(data.email)) {
			queryColumn.push('email = ?');
		}

		if (dataValidation(data.password)) {
			queryColumn.push('password = ?');
		}

		if (dataValidation(data.nickname)) {
			queryColumn.push('nickname = ?');
		}

		if (dataValidation(data.avatar)) {
			queryColumn.push('avatar = ?');
		}

		if (dataValidation(data.froze)) {
			queryColumn.push('froze = ?');
		}

		if (dataValidation(data.ban)) {
			queryColumn.push('ban = ?');
		}
		queryColumn = queryColumn.join(', ');

		// 组合查询语句的值
		let queryValue = [];
		if (dataValidation(data.email)) {
			queryValue.push(data.email);
		}

		if (dataValidation(data.password)) {
			// 使用 bcrypt 算法对密码进行哈希加盐处理
			const password = await bcrypt.hash(data.password, 10);
			queryValue.push(password);
		}

		if (dataValidation(data.nickname)) {
			queryValue.push(data.nickname);
		}

		if (dataValidation(data.avatar)) {
			// 提取头像文件的base64数据并转换为Buffer
			const avatarBuffer = Buffer.from(data.avatar.replace(/^data:.+;base64,/, ''), 'base64');
			queryValue.push(avatarBuffer);
		}

		if (dataValidation(data.froze)) {
			queryValue.push(data.froze);
		}

		if (dataValidation(data.ban)) {
			queryValue.push(data.ban);
		}
		queryValue.push(data.id);

		// 从数据库中修改用户数据
		let query = `UPDATE icedminilemon_user.user SET ${queryColumn} WHERE id = ?`;
		await database.query(query, queryValue);

		return res.status(200).json({ status: 'SUCCESS' });
	} catch (error) {
		console.log(error);
		return res.status(500).json({ status: 'ERROR', message: '服务端发生错误，请联系开发者检查问题' });
	}
};