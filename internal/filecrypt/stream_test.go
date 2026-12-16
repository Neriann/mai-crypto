package filecrypt

import (
    "bytes"
    "testing"
)

func TestStreamingCompatibility(t *testing.T) {
    for _, name := range []string{"macguffin","magenta"} {
        key := make([]byte,16)
        for _, n := range []int{0,1,7,8,15,16,StreamBatch-1,StreamBatch,StreamBatch+1,2*StreamBatch+13} {
            plain := bytes.Repeat([]byte{0x73},n)
            var encrypted, result bytes.Buffer
            if err := SealStream(name,key,bytes.NewReader(plain),&encrypted); err != nil { t.Fatal(err) }
            old, err := Open(name,key,encrypted.Bytes())
            if err != nil || !bytes.Equal(old,plain) { t.Fatalf("stream to old: %d %v",n,err) }
            legacy, err := Seal(name,key,plain)
            if err != nil { t.Fatal(err) }
            if err := OpenStream(name,key,bytes.NewReader(legacy),&result); err != nil || !bytes.Equal(result.Bytes(),plain) {
                t.Fatalf("old to stream: %d %v",n,err)
            }
            corrupted := bytes.Clone(encrypted.Bytes())
            corrupted[len(corrupted)-1] ^= 1
            result.Reset()
            if err := OpenStream(name,key,bytes.NewReader(corrupted),&result); err == nil || result.Len()!=0 {
                t.Fatal("invalid MAC yielded plaintext")
            }
        }
    }
}
