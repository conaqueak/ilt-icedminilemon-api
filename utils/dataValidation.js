export default function checkDataValidation(data) {
	// 检查是否为 undefined 或 null
	if (data === undefined || data === null) {
		return false;
	}

	// 检查是否为空字符串
	if (typeof data === 'string' && data === '') {
		return false;
	}

	// 检查是否为空数组
	if (Array.isArray(data) && data.length === 0) {
		return false;
	}

	// 检查是否为空对象
	if (typeof data === 'object' && !Array.isArray(data) && Object.keys(data).length === 0) {
		return false;
	}

	// 检查是否为空 Map 或 Set
	if ((data instanceof Map || data instanceof Set) && data.size === 0) {
		return false;
	}

	return true;
}