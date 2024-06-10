import fs from 'fs';

// 申请获取服务端非对称加密公钥
export async function getServerPublicKey(req, res) {
    try {
        const key = fs.readFileSync('./keys/server-public-key.pem', 'utf8');

        return res.status(200).json({ status: 'SUCCESS', key: key });
    } catch (error) {
        console.log(error.message);
        return res.status(500).json({ status: 'ERROR', message: '服务端发生错误，请联系开发者检查问题' });
    }
};