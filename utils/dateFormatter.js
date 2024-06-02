export default function convertTimestampMSToStringObject(timestampMS) {
	if (!(timestampMS instanceof Number)) {
		console.error('函数参数类型不正确。');
		return;
	}

	const dateObject = new Date(timestampMS);

	let day = dateObject.getDay();

	switch (day) {
		case 0: day = '日'; break;
		case 1: day = '一'; break;
		case 2: day = '二'; break;
		case 3: day = '三'; break;
		case 4: day = '四'; break;
		case 5: day = '五'; break;
		case 6: day = '六'; break;
	}

	const stringObject = {
		year: dateObject.getFullYear().toString(),
		month: (dateObject.getMonth() + 1).toString().padStart(2, '0'),
		date: dateObject.getDate().toString().padStart(2, '0'),
		hour: dateObject.getHours().toString().padStart(2, '0'),
		minute: dateObject.getMinutes().toString().padStart(2, '0'),
		second: dateObject.getSeconds().toString().padStart(2, '0'),
		milisecond: dateObject.getMilliseconds().toString().padStart(3, '0'),
		day: day
	}

	return stringObject;
}

export function convertTimestampMSToLongWordString(timestampMS) {
	if (!(timestampMS instanceof Number)) {
		console.error('函数参数类型不正确。');
		return;
	}

	const object = convertTimestampMSToStringObject(timestampMS);

	return `${object.year}年${object.month}月${object.date}日 ${object.hour}:${object.minute}:${object.second}（周${object.day}）`;
}

export function convertTimestampMSToShortWordString(timestampMS) {
	if (!(timestampMS instanceof Number)) {
		console.error('函数参数类型不正确。');
		return;
	}

	const object = convertTimestampMSToStringObject(timestampMS);

	return `${object.month}月${object.date}日 ${object.hour}:${object.minute}`;
}

export function convertTimestampMSToLongAbbrString(timestampMS) {
	if (!(timestampMS instanceof Number)) {
		console.error('函数参数类型不正确。');
		return;
	}

	const object = convertTimestampMSToStringObject(timestampMS);

	return `${object.year}-${object.month}-${object.date} ${object.hour}:${object.minute}:${object.second}`;
}

export function convertTimestampMSToShortAbbrString(timestampMS) {
	if (!(timestampMS instanceof Number)) {
		console.error('函数参数类型不正确。');
		return;
	}

	const object = convertTimestampMSToStringObject(timestampMS);

	return `${object.month}-${object.date} ${object.hour}:${object.minute}`;
}

export function convertDurationSToText(durationS) {
	let durationText = '';

	if (durationS < 60) {
		durationText = `${durationS}秒`;
	} else if (durationS < 60 * 60 && durationS % 60 === 0) {
		durationText = `${Math.trunc(durationS / 60)}分钟`;
	} else if (durationS < 60 * 60 && durationS % 60 !== 0) {
		durationText = `${Math.trunc(durationS / 60)}分${durationS % 60}秒`;
	} else if (durationS < 60 * 60 * 24 && durationS / 60 % 60 === 0) {
		durationText = `${Math.trunc(durationS / 60 / 60)}小时`;
	} else if (durationS < 60 * 60 * 24 && durationS / 60 % 60 !== 0) {
		durationText = `${Math.trunc(durationS / 60 / 60)}时${Math.trunc(durationS / 60 % 60)}分`;
	} else {
		durationText = `${Math.trunc(durationS / 60 / 60 / 24)}天`;
	}

	return durationText;
}