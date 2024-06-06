import fs from 'fs';
import NodeRSA from 'node-rsa';
import CryptoJS from 'crypto-js';

export function decrypt(encryptedData, encryptedSymKey) {
	try {
		// 读取非对称私钥
		const privateKey = fs.readFileSync('./keys/server-private-key.pem', 'utf8');

		// 对加密过的对称密钥进行解密
		const decryptor = new NodeRSA(privateKey, 'pkcs8-private-pem', {
			environment: 'browser',
			encryptionScheme: 'pkcs1'
		});
		const symKey = decryptor.decrypt(encryptedSymKey, 'utf8');

		// 对加密过的明文数据进行解密
		const data = CryptoJS.AES.decrypt(encryptedData, symKey).toString(CryptoJS.enc.Utf8);

		// 返回明文数据
		return data;
	} catch (error) {
		console.log('解密失败：', error);
	}
}

export function encrypt(data) {
	try {
		// 生成随机的16位对称密钥
		const symKey = CryptoJS.lib.WordArray.random(16).toString(CryptoJS.enc.Hex);

		// 使用对称加密对明文数据进行加密
		const encryptedData = CryptoJS.AES.encrypt(data, symKey).toString();

		// 读取非对称公钥
		const publicKey = fs.readFileSync('./keys/client-public-key.pem', 'utf8');

		// 对对称密钥进行加密
		const encryptor = new NodeRSA(publicKey, 'pkcs8-public-pem', {
			environment: 'browser',
			encryptionScheme: 'pkcs1'
		});
		const encryptedSymKey = encryptor.encrypt(symKey, 'base64');

		// 返回加密后的数据和加密后的对称密钥
		return { encryptedData: encryptedData, encryptedSymKey: encryptedSymKey };
	} catch (error) {
		console.log('加密失败：', error);
	}
}