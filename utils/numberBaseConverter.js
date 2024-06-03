export function toBase16(number) {
	if (number < 10) return number.toString();

	const base36CharacterSet = '0123456789ABCDEF';

	const isNegative = number < 0;
	if (isNegative) number = Math.abs(number);

	let result = '';

	while (number > 0) {
		result = base36CharacterSet[number % 16] + result;
		number = Math.floor(number / 16);
	}

	return result;
}