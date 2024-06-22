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