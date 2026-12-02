package aka

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestMilenageMatchesTheConformanceSets(t *testing.T) {
	sets := []struct {
		name                       string
		k, rand, sqn, amf, op, opc string
		f1, f1s, f2, f5, f3, f4    string
		f5s                        string
	}{
		{
			name: "set 1",
			k:    "465b5ce8b199b49faa5f0a2ee238a6bc",
			rand: "23553cbe9637a89d218ae64dae47bf35",
			sqn:  "ff9bb4d0b607",
			amf:  "b9b9",
			op:   "cdc202d5123e20f62b6d676ac72cb318",
			opc:  "cd63cb71954a9f4e48a5994e37a02baf",
			f1:   "4a9ffac354dfafb3",
			f1s:  "01cfaf9ec4e871e9",
			f2:   "a54211d5e3ba50bf",
			f5:   "aa689c648370",
			f3:   "b40ba9a3c58b2a05bbf0d987b21bf8cb",
			f4:   "f769bcd751044604127672711c6d3441",
			f5s:  "451e8beca43b",
		},
		{
			name: "set 3",
			k:    "fec86ba6eb707ed08905757b1bb44b8f",
			rand: "9f7c8d021accf4db213ccff0c7f71a6a",
			sqn:  "9d0277595ffc",
			amf:  "725c",
			op:   "dbc59adcb6f9a0ef735477b7fadf8374",
			opc:  "1006020f0a478bf6b699f15c062e42b3",
			f1:   "9cabc3e99baf7281",
			f1s:  "95814ba2b3044324",
			f2:   "8011c48c0c214ed2",
			f5:   "33484dc2136b",
			f3:   "5dbdbb2954e8f3cde665b046179a5098",
			f4:   "59a92d3b476a0443487055cf88b2307b",
			f5s:  "deacdd848cc6",
		},
		{
			name: "set 20",
			k:    "90dca4eda45b53cf0f12d7c9c3bc6a89",
			rand: "9fddc72092c6ad036b6e464789315b78",
			sqn:  "20f813bd4141",
			amf:  "61df",
			op:   "3ffcfe5b7b1111589920d3528e84e655",
			opc:  "cb9cccc4b9258e6dca4760379fb82581",
			f1:   "09db94eab4f8149e",
			f1s:  "a29468aa9775b527",
			f2:   "a95100e2760952cd",
			f5:   "83cfd54db913",
			f3:   "b5f2da03883b69f96bf52e029ed9ac45",
			f4:   "b4721368bc16ea67875c5598688bb0ef",
			f5s:  "4f2039392ddc",
		},
	}
	for _, tc := range sets {
		t.Run(tc.name, func(t *testing.T) {
			k := h(t, tc.k)
			gotOPc, err := OPc(k, h(t, tc.op))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(gotOPc, h(t, tc.opc)) {
				t.Fatalf("OPc = %x", gotOPc)
			}
			out, err := Compute(k, gotOPc, h(t, tc.rand), h(t, tc.sqn), h(t, tc.amf))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(out.MACA, h(t, tc.f1)) || !bytes.Equal(out.MACS, h(t, tc.f1s)) ||
				!bytes.Equal(out.RES, h(t, tc.f2)) || !bytes.Equal(out.AK, h(t, tc.f5)) ||
				!bytes.Equal(out.CK, h(t, tc.f3)) || !bytes.Equal(out.IK, h(t, tc.f4)) ||
				!bytes.Equal(out.AKStar, h(t, tc.f5s)) {
				t.Fatalf("MAC-A %x MAC-S %x RES %x AK %x CK %x IK %x AK* %x",
					out.MACA, out.MACS, out.RES, out.AK, out.CK, out.IK, out.AKStar)
			}
		})
	}
}

func TestKASMEUsesTheServingNetworkAndTheConcealedSequence(t *testing.T) {
	k := h(t, "465b5ce8b199b49faa5f0a2ee238a6bc")
	opc := h(t, "cd63cb71954a9f4e48a5994e37a02baf")
	sqn := h(t, "000000000020") // SEQ 1, IND 0
	out, err := Compute(k, opc, h(t, "23553cbe9637a89d218ae64dae47bf35"), sqn, EPSAMF)
	if err != nil {
		t.Fatal(err)
	}
	snid := []byte{0x00, 0xf1, 0x10}
	concealed := make([]byte, 6)
	for i := range concealed {
		concealed[i] = sqn[i] ^ out.AK[i]
	}
	kasme, err := KASME(out.CK, out.IK, snid, concealed)
	if err != nil {
		t.Fatal(err)
	}
	const want = "e4903528c0cc772066d77f3de4f6855d26e7e75bc06642e69d05b284e7ee9007"
	if hex.EncodeToString(kasme) != want {
		t.Fatalf("KASME %x", kasme)
	}
	otherNet, err := KASME(out.CK, out.IK, []byte{0x00, 0xf1, 0x20}, concealed)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(kasme, otherNet) {
		t.Fatal("KASME ignored the serving network")
	}
	otherSQN := append([]byte(nil), concealed...)
	otherSQN[0] ^= 0xff
	otherSeq, err := KASME(out.CK, out.IK, snid, otherSQN)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(kasme, otherSeq) {
		t.Fatal("KASME ignored the concealed sequence")
	}
}

func TestSequenceNumberFreshnessFollowsTheUSIMArray(t *testing.T) {
	var seqs [Indices]uint64
	if !Accept(&seqs, 1, 0) {
		t.Fatal("first SEQ was rejected")
	}
	if Accept(&seqs, 1, 0) {
		t.Fatal("replayed SEQ was accepted")
	}
	if Accept(&seqs, 1+Delta+1, 0) {
		t.Fatal("SEQ past delta was accepted")
	}
	if !Accept(&seqs, 2, 1) {
		t.Fatal("SEQ on a second index was rejected")
	}
	seq, ind := Highest(seqs)
	if seq != 2 || ind != 1 {
		t.Fatalf("highest = %d index %d", seq, ind)
	}
	if Accept(&seqs, 2, 1) {
		t.Fatal("replayed SEQ on the second index was accepted")
	}
	if !Accept(&seqs, 2, 0) {
		t.Fatal("a newer SEQ on the first index was rejected")
	}
}

func TestEncodeSQNRoundTrip(t *testing.T) {
	raw, err := EncodeSQN(1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, []byte{0, 0, 0, 0, 0, 0x20}) {
		t.Fatalf("SQN = %x", raw)
	}
	seq, ind, err := DecodeSQN(raw)
	if err != nil {
		t.Fatal(err)
	}
	if seq != 1 || ind != 0 {
		t.Fatalf("seq %d ind %d", seq, ind)
	}
}

func h(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
