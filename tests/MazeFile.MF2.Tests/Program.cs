using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using MazeFile;

internal static class Program
{
    private const string PackageVector = "4d5a5732000102030405060708090a0b0c0d0e0f000102030405060708090a0b0c0d0e0f1011121314151617a0a1a2a3a4a5a6a7a8a9aaabacadaeaf02000000534156450e00000000000000000000000000000000000000000000000600000049bcf1f80bbc48b9c56dd14dff25eaa8d3d1cd204d08094398c12433671dd71961b67b1da909c46899d55431d578";
    private const string MazeVector = "7dc558eb59e33a79aad5160fe9d08322fa8052def20724e2e6766be07b3fedd71d26f9477f4bc3456e2a627d01ff0456c90d869c75f1d516b86c8b5eee4bc29f9eececa03571d394bdee22684616b53e";
    private static int _checks;

    private static int Main(string[] args)
    {
        try
        {
            if (args.Length == 2 && args[0] == "verify-browser") VerifyBrowser(args[1]); else RunAll(args.Length == 1 ? args[0] : "cross-csharp.json");
            Console.WriteLine($"ALL TESTS PASSED ({_checks} checks)"); return 0;
        }
        catch (Exception error) { Console.Error.WriteLine(error); return 1; }
    }

    private static void RunAll(string crossPath)
    {
        StandardVectors(); FixedVectors(); RoundTrips(); Rejections(); PublicApis(); KeyDerivationContracts(); WriteCross(crossPath);
        Console.WriteLine("Internal regression passed: " + crossPath);
    }

    private static void StandardVectors()
    {
        EqualHex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
            MF2Cryptography.HkdfSha256(Repeat(11,22), Hex("000102030405060708090a0b0c"), Hex("f0f1f2f3f4f5f6f7f8f9"), 42), "HKDF");
        byte[] key = Sequence(32,0);
        byte[] hchachaOutput = new byte[32];
        MF2Cryptography.HChaCha20(key, Hex("000000090000004a0000000031415927"), hchachaOutput);
        EqualHex("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc", hchachaOutput, "HChaCha20");
        byte[] chachaOutput = new byte[64];
        MF2Cryptography.ChaCha20Block(key, Hex("000000090000004a00000000"), 1, chachaOutput);
        EqualHex("10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4ed2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e", chachaOutput, "ChaCha20");
        Check(MF2.GenerateKey().Length == 32, "GenerateKey");
    }

    private static MF2Options FixedOptions(byte[]? salt = null, byte[]? nonce = null, byte[]? seed = null, int rounds = 6)
        => new MF2Options { Salt = salt ?? Sequence(16,0), Nonce = nonce ?? Sequence(24,0), MazeSeed = seed ?? Sequence(16,0xa0),
            MazeRounds = rounds, FileType = Encoding.ASCII.GetBytes("SAVE"), AppData = new byte[16] };

    private static void FixedVectors()
    {
        byte[] key = Sequence(32,0), input = Enumerable.Range(0,80).Select(i => (byte)(i*37+11)).ToArray();
        byte[] woven = MF2.MazeWeave(input,key,Sequence(16,0xa0),6);
        EqualHex(MazeVector,woven,"MazeWeave vector"); Equal(input,MF2.MazeUnweave(woven,key,Sequence(16,0xa0),6),"Maze inverse");
        byte[] plain = Encoding.UTF8.GetBytes("Hello, MF2_V2!"), package = MF2.Encrypt(plain,key,FixedOptions());
        EqualHex(PackageVector,package,"complete package vector");
        using MF2DecryptedFile result = MF2.Decrypt(package,key);
        Equal(plain,result.Plaintext,"fixed decrypt"); Check(result.Version == 2 && result.MazeRounds == 6,"fixed metadata");
        Equal(plain,MF2.DecryptBytes(package,key),"DecryptBytes");
        Check(MF2.TryDecrypt(package,key,out MF2DecryptedFile? valid),"TryDecrypt"); valid!.Dispose();
    }

    private static void RoundTrips()
    {
        int[] lengths = {0,1,2,3,4,5,7,15,16,31,32,63,64,65,79,80,127,128,223,224,225,255,256,257,511,512,513,1024,4096};
        foreach (int length in lengths) for (int rounds=2; rounds<=12; rounds++)
        {
            byte[] input=Pattern(length,length*19+7), key=Pattern(32,length+rounds), seed=Pattern(16,length*3+rounds);
            Equal(input,MF2.MazeUnweave(MF2.MazeWeave(input,key,seed,rounds),key,seed,rounds),$"maze {length}/{rounds}");
        }
        foreach (int length in new[]{0,1,3,4,63,64,224,255,256,257,1024,89713}) for (int rounds=2; rounds<=12; rounds+=2)
        {
            byte[] key=Pattern(32,length+rounds*7), plain=Pattern(length,length*5+rounds);
            MF2Options options=FixedOptions(Pattern(16,length+1),Pattern(24,length+2),Pattern(16,length+3),rounds);
            options.FileType=Pattern(4,length+4); options.AppData=Pattern(16,length+5);
            byte[] package=MF2.Encrypt(plain,key,options); Check(package.Length==length+128,"overhead");
            using MF2DecryptedFile result=MF2.Decrypt(package,key,new MF2DecryptionOptions{ExpectedFileType=options.FileType,ExpectedAppData=options.AppData});
            Equal(plain,result.Plaintext,$"package {length}/{rounds}"); Equal(options.FileType,result.FileType,"type"); Equal(options.AppData,result.AppData,"appdata");
        }
        foreach (int length in new[]{1,2,3,4,64,256})
        {
            int[] path=MF2.PreviewMazePath(new byte[32],new byte[16],new byte[16],length,0);
            Check(path.OrderBy(x=>x).SequenceEqual(Enumerable.Range(0,length)),"path permutation");
        }
    }

    private static void Rejections()
    {
        byte[] key=Sequence(32,0), package=Hex(PackageVector);
        for(int i=0;i<package.Length;i++)
        {
            byte[] changed=(byte[])package.Clone(); changed[i]^=1;
            Check(!MF2.TryDecrypt(changed,key,out MF2DecryptedFile? result)&&result==null,$"tamper {i}");
        }
        for(int length=0;length<package.Length;length++) Check(!MF2.TryDecrypt(package.Take(length).ToArray(),key,out _),$"truncate {length}");
        Check(!MF2.TryDecrypt(package.Concat(new byte[]{0}).ToArray(),key,out _),"append");
        Check(!MF2.TryDecrypt(package,Sequence(32,1),out _),"wrong key");
        Throws<MF2AuthenticationException>(()=>MF2.Decrypt(package,Sequence(32,1)),"wrong key exception");
        foreach(int round in new[]{0,1,13,255})
        { byte[] changed=(byte[])package.Clone(); changed[92]=(byte)round; Throws<MF2FormatException>(()=>MF2.Decrypt(changed,key),"round"); }
        foreach(int offset in new[]{93,94,95})
        { byte[] changed=(byte[])package.Clone(); changed[offset]=1; Throws<MF2FormatException>(()=>MF2.Decrypt(changed,key),"reserved"); }
        Throws<MF2MetadataException>(()=>MF2.Decrypt(package,key,new MF2DecryptionOptions{ExpectedFileType=Encoding.ASCII.GetBytes("FAIL")}),"expected type");
        Throws<MF2MetadataException>(()=>MF2.Decrypt(package,key,new MF2DecryptionOptions{ExpectedAppData=Repeat(1,16)}),"expected appdata");
        Throws<ArgumentException>(()=>MF2.Encrypt(Array.Empty<byte>(),new byte[31]),"short key");
        Throws<ArgumentOutOfRangeException>(()=>MF2.MazeWeave(Array.Empty<byte>(),key,new byte[16],13),"round range");
    }

    private static void PublicApis()
    {
        byte[] key=Pattern(32,17);
        foreach(string text in new[]{"","Hello, MF2_V2!","你好，迷宫！🎮","a\nb\u0000c"})
            Check(MF2.DecryptText(MF2.EncryptText(text,key),key)==text,"text API");
        byte[] plain=Pattern(5000,123); MF2Options options=FixedOptions(Pattern(16,1),Pattern(24,2),Pattern(16,3),7);
        using MemoryStream input=new MemoryStream(plain,false), packed=new MemoryStream(); MF2.Encrypt(input,packed,key,options);
        Equal(MF2.Encrypt(plain,key,options),packed.ToArray(),"stream encrypt"); packed.Position=0;
        using(MF2DecryptedFile result=MF2.Decrypt(packed,key)) Equal(plain,result.Plaintext,"stream decrypt");
        byte[] expectedStreamPackage = packed.ToArray();
        using (NonSeekableReadStream nonSeekableInput = new NonSeekableReadStream(plain))
        using (MemoryStream nonSeekablePacked = new MemoryStream())
        {
            MF2.Encrypt(nonSeekableInput, nonSeekablePacked, key, options);
            Equal(expectedStreamPackage, nonSeekablePacked.ToArray(), "non-seekable stream encrypt");
        }
        using (NonSeekableReadStream nonSeekablePackage = new NonSeekableReadStream(expectedStreamPackage))
        using (MF2DecryptedFile result = MF2.Decrypt(nonSeekablePackage, key))
            Equal(plain, result.Plaintext, "non-seekable stream decrypt");
        MF2DecryptedFile disposable=MF2.Decrypt(MF2.Encrypt(plain,key,options),key); byte[] sensitive=disposable.Plaintext; disposable.Dispose();
        Check(sensitive.All(x=>x==0)&&disposable.Plaintext.Length==0,"dispose");

        string root=Path.Combine(Path.GetTempPath(),"mf2-tests-"+Guid.NewGuid().ToString("N")); Directory.CreateDirectory(root);
        try
        {
            string file=Path.Combine(root,"存档.dat"); File.WriteAllBytes(file,plain);
            string packedFile=MF2.EncryptFile(file,key); Check(packedFile==Path.GetFullPath(file+".mf2"),"file extension");
            File.Delete(file); Check(MF2.DecryptFile(packedFile,key)==Path.GetFullPath(file),"suffix removal"); Equal(plain,File.ReadAllBytes(file),"file roundtrip");
            string output=Path.Combine(root,"explicit.bin"); MF2.DecryptFile(packedFile,key,output); Equal(plain,File.ReadAllBytes(output),"explicit output");
            string noSuffix=Path.Combine(root,"container.bin"); File.Copy(packedFile,noSuffix);
            Check(MF2.DecryptFile(noSuffix,key)==Path.GetFullPath(noSuffix+".decrypted"),"decrypted suffix");
            string never=Path.Combine(root,"never.bin"); Throws<MF2AuthenticationException>(()=>MF2.DecryptFile(packedFile,Pattern(32,99),never),"file auth"); Check(!File.Exists(never),"no file on failure");
            File.WriteAllBytes(output,new byte[]{1,2,3}); Throws<MF2AuthenticationException>(()=>MF2.DecryptFile(packedFile,Pattern(32,99),output),"preserve output"); Equal(new byte[]{1,2,3},File.ReadAllBytes(output),"preserved");
            string asyncPacked=Path.Combine(root,"async.mf2"), asyncOut=Path.Combine(root,"async.out");
            MF2.EncryptFileAsync(file,key,asyncPacked).GetAwaiter().GetResult(); MF2.DecryptFileAsync(asyncPacked,key,asyncOut).GetAwaiter().GetResult(); Equal(plain,File.ReadAllBytes(asyncOut),"async files");
            byte[] asyncPackage=MF2.EncryptAsync(plain,key).GetAwaiter().GetResult();
            using MF2DecryptedFile asyncResult=MF2.DecryptAsync(asyncPackage,key).GetAwaiter().GetResult(); Equal(plain,asyncResult.Plaintext,"async bytes");
        }
        finally { Directory.Delete(root,true); }
    }

    private static void KeyDerivationContracts()
    {
        byte[] password = Encoding.UTF8.GetBytes("contract-test");
        byte[] salt = Sequence(16, 31);
        TestKeyOptions options = new TestKeyOptions();
        StubProvider provider = new StubProvider(7);
        byte[] key = MF2.DeriveKey(provider, password, salt, options);
        Check(key.Length == MF2.KeySize && key.All(x => x == 7), "derive output length");
        Check(provider.SeenPassword == password && provider.SeenSalt == salt && provider.SeenOptions == options, "derive forwards original inputs");
        Check(provider.AlgorithmId == "stub", "provider algorithm id");

        StubProvider second = new StubProvider(19);
        byte[] secondKey = MF2.DeriveKey(second, password, salt, options);
        Check(secondKey.All(x => x == 19) && key.All(x => x == 7), "independent providers do not share state");
        Check(!ReferenceEquals(key, secondKey), "providers return independent arrays");

        Throws<ArgumentNullException>(() => MF2.DeriveKey(null!, password, salt, options), "null provider");
        Throws<ArgumentNullException>(() => MF2.DeriveKey(provider, null!, salt, options), "null password");
        Throws<ArgumentNullException>(() => MF2.DeriveKey(provider, password, null!, options), "null kdf salt");
        Throws<ArgumentNullException>(() => MF2.DeriveKey(provider, password, salt, null!), "null kdf options");
        StubProvider shortProvider = new StubProvider(1, 31);
        Throws<InvalidOperationException>(() => MF2.DeriveKey(shortProvider, password, salt, options), "short provider key");
        Check(shortProvider.Result!.All(x => x == 0), "short provider key cleared");
        StubProvider longProvider = new StubProvider(1, 33);
        Throws<InvalidOperationException>(() => MF2.DeriveKey(longProvider, password, salt, options), "long provider key");
        Check(longProvider.Result!.All(x => x == 0), "long provider key cleared");
        provider.Result = null;
        Throws<InvalidOperationException>(() => MF2.DeriveKey(provider, password, salt, options), "null provider key");
        Throws<ProviderSentinelException>(() => MF2.DeriveKey(new ThrowingProvider(), password, salt, options), "provider exception passthrough");

        Task<byte[]>[] work = Enumerable.Range(0, 16).Select(i => Task.Run(() =>
            MF2.DeriveKey(new StubProvider((byte)i), password, salt, options))).ToArray();
        Task.WaitAll(work);
        for (int i = 0; i < work.Length; i++)
            Check(work[i].Result.All(x => x == i), "stateless concurrent provider " + i);
    }

    private static void WriteCross(string path)
    {
        int[] lengths={0,1,2,3,4,5,31,32,63,64,65,127,128,223,224,225,255,256,257,511,4096,89713}; List<CrossCase> cases=new List<CrossCase>();
        for(int i=0;i<lengths.Length;i++)
        {
            int length=lengths[i], rounds=2+i%11;
            CrossCase item=new CrossCase{name=$"csharp-{i}-{length}-{rounds}",key=ToHex(Pattern(32,i*17+3)),salt=ToHex(Pattern(16,i*19+5)),
                nonce=ToHex(Pattern(24,i*23+7)),mazeSeed=ToHex(Pattern(16,i*29+9)),rounds=rounds,fileType=ToHex(Pattern(4,i*31+11)),
                appData=ToHex(Pattern(16,i*37+13)),plaintext=ToHex(Pattern(length,i*41+15))};
            MF2Options options=new MF2Options{Salt=Hex(item.salt),Nonce=Hex(item.nonce),MazeSeed=Hex(item.mazeSeed),MazeRounds=rounds,FileType=Hex(item.fileType),AppData=Hex(item.appData)};
            item.package=ToHex(MF2.Encrypt(Hex(item.plaintext),Hex(item.key),options));
            item.previewPath=MF2.PreviewMazePath(Hex(item.key),Hex(item.salt),Hex(item.mazeSeed),64,i%12); cases.Add(item);
        }
        File.WriteAllText(path,JsonSerializer.Serialize(cases)); Check(cases.Count==22,"cross count");
    }

    private static void VerifyBrowser(string path)
    {
        List<CrossCase> cases=JsonSerializer.Deserialize<List<CrossCase>>(File.ReadAllText(path))??throw new Exception("No cases"); Check(cases.Count>=22,"browser count");
        foreach(CrossCase item in cases)
        {
            using MF2DecryptedFile result=MF2.Decrypt(Hex(item.package),Hex(item.key),new MF2DecryptionOptions{ExpectedFileType=Hex(item.fileType),ExpectedAppData=Hex(item.appData)});
            Equal(Hex(item.plaintext),result.Plaintext,item.name); Check(result.MazeRounds==item.rounds,"browser rounds");
        }
        Console.WriteLine($"C# independently decrypted {cases.Count} browser packages");
    }

    private static byte[] Pattern(int length,int seed)
    {
        byte[] output=new byte[length]; uint state=unchecked((uint)(seed*0x9e3779b9+0x6d617a65));
        for(int i=0;i<length;i++){state^=state<<13;state^=state>>17;state^=state<<5;output[i]=(byte)(state^(uint)i*37u);} return output;
    }
    private static byte[] Sequence(int length,int start)=>Enumerable.Range(0,length).Select(i=>(byte)(start+i)).ToArray();
    private static byte[] Repeat(byte value,int length)=>Enumerable.Repeat(value,length).ToArray();
    private static byte[] Hex(string value){byte[] output=new byte[value.Length/2];for(int i=0;i<output.Length;i++)output[i]=Convert.ToByte(value.Substring(i*2,2),16);return output;}
    private static string ToHex(byte[] value)=>string.Concat(value.Select(x=>x.ToString("x2")));
    private static void Equal(byte[] expected,byte[] actual,string name)=>Check(expected.SequenceEqual(actual),name);
    private static void EqualHex(string expected,byte[] actual,string name){string hex=ToHex(actual);Check(hex==expected,name+"\n"+hex);}
    private static void Check(bool condition,string name){_checks++;if(!condition)throw new Exception("FAILED: "+name);}
    private static void Throws<T>(Action action,string name)where T:Exception
    {_checks++;try{action();}catch(T){return;}catch(Exception error){throw new Exception("Wrong exception: "+name,error);}throw new Exception("Missing exception: "+name);}

    private sealed class TestKeyOptions : MF2KeyDerivationOptions { }

    private sealed class StubProvider : IMF2KeyDerivationProvider
    {
        internal byte[]? Result;
        internal byte[]? SeenPassword;
        internal byte[]? SeenSalt;
        internal MF2KeyDerivationOptions? SeenOptions;

        internal StubProvider(byte fill, int length = MF2.KeySize)
            => Result = Enumerable.Repeat(fill, length).ToArray();

        public string AlgorithmId => "stub";

        public byte[] DeriveKey(byte[] password, byte[] salt, MF2KeyDerivationOptions options)
        {
            SeenPassword = password;
            SeenSalt = salt;
            SeenOptions = options;
            return Result!;
        }
    }

    private sealed class ThrowingProvider : IMF2KeyDerivationProvider
    {
        public string AlgorithmId => "throwing";
        public byte[] DeriveKey(byte[] password, byte[] salt, MF2KeyDerivationOptions options)
            => throw new ProviderSentinelException();
    }

    private sealed class ProviderSentinelException : Exception { }
}

internal sealed class CrossCase
{
    public string name{get;set;}=""; public string key{get;set;}=""; public string salt{get;set;}="";
    public string nonce{get;set;}=""; public string mazeSeed{get;set;}=""; public int rounds{get;set;}
    public string fileType{get;set;}=""; public string appData{get;set;}=""; public string plaintext{get;set;}="";
    public string package{get;set;}=""; public int[]? previewPath{get;set;}
}

internal sealed class NonSeekableReadStream : Stream
{
    private readonly byte[] _data; private int _position;
    internal NonSeekableReadStream(byte[] data) { _data = data; }
    public override bool CanRead => true; public override bool CanSeek => false; public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override int Read(byte[] buffer, int offset, int count)
    {
        int take = Math.Min(Math.Min(7, count), _data.Length - _position);
        if (take == 0) return 0; Array.Copy(_data, _position, buffer, offset, take); _position += take; return take;
    }
    public override void Flush() { } public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}
