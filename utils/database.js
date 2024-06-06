import mysql from 'mysql2/promise';
import { createRequire } from 'module';

const require = createRequire(import.meta.url);
const config = require('../config.json');

export default function createPool() {
	const dbConfig = config.ENVIRONMENT === 'DEVELOPMENT'
		? {
			host: '127.0.0.1',
			user: 'root',
			password: 'toor',
			multipleStatements: true
		}
		: {
			host: '47.106.148.143',
			user: 'root',
			password: 'toor',
			multipleStatements: true
		};

	return mysql.createPool(dbConfig);
};