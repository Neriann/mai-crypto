package macguffin

// Each row selects two bits each from a, b, and c, starting with index bit 0.
var inputBits = [8][6]uint{
	{2, 5, 6, 9, 11, 13},
	{1, 4, 7, 10, 8, 14},
	{3, 6, 8, 13, 0, 15},
	{12, 14, 1, 2, 4, 10},
	{0, 10, 3, 14, 6, 12},
	{7, 8, 12, 15, 1, 5},
	{9, 15, 5, 11, 2, 7},
	{11, 13, 0, 4, 3, 9},
}

// Table 3 from Blaze and Schneier, indexed in the order used by the appendix.
var substitutions = [8]string{
	"20033110023033211220022313310112" + "03122220300301313123311212201003",
	"31132021033012023210013220031321" + "03221231210330101320210230110233",
	"23013023011030121032211232030321" + "31020330203312013013022113212012",
	"13322311000330211001201231220233" + "21033000223113323310112312012002",
	"02230012102133012110133231032230" + "03021231213210233033201302100121",
	"22132030310203210031130220131132" + "30213012032123121302012110303203",
	"03300321300321321221311210230210" + "10033332211012212331002302103102",
	"31032302023131102231102310022310" + "10310211302222030302233031111023",
}

func transform(a, b, c uint16, key [3]uint16) uint16 {
	words := [3]uint16{a ^ key[0], b ^ key[1], c ^ key[2]}
	var output uint16
	for box, bits := range inputBits {
		var index uint16
		for i, bit := range bits {
			index |= ((words[i/2] >> bit) & 1) << i
		}
		output |= uint16(substitutions[box][index]-'0') << (2 * box)
	}
	return output
}
