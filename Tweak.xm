// WeTypeSpoof —— 让微信输入法认为自己跑在 iPhone16,2（15 Pro Max）上，
// 从而放出「语音免跳转」模式（官方只对 15 Pro 以上机型开放）。
//
// 关键：微信输入法启动时会用 -[WBUinGenerator checkDeviceMachine] 拿
// sysctlbyname("hw.machine") 的**真实**结果去校验并重写
// AppGroup/.../WBUin/DeviceMachine 缓存。所以只改缓存文件没用（会被改回），
// 必须让 sysctl 这一层就返回假机型，做到「文件 / sysctl / RN 层」三边一致。
//
// 覆盖面：sysctlbyname / uname / sysctl 三个入口统一改，只要有一处漏掉
// 就会出现「文件是 16,2、sysctl 是 15,3」的不一致，进而被 checkDeviceMachine 判回。
//
// 注入范围由 WeTypeSpoof.plist 限定：
//   com.tencent.wetype          主 App（设置页 UI、机型缓存写入方）
//   com.tencent.wetype.keyboard 键盘扩展（wc-voice 免跳转判定的实际执行方）

#import <Foundation/Foundation.h>
#import <sys/sysctl.h>
#import <sys/utsname.h>
#import <string.h>
#import <substrate.h>

#define WTS_FAKE_MACHINE "iPhone16,2"

static int (*wt_orig_sysctlbyname)(const char *, void *, size_t *, void *, size_t);
static int (*wt_orig_uname)(struct utsname *);
static int (*wt_orig_sysctl)(int *, u_int, void *, size_t *, void *, size_t);

// sysctlbyname 的 oldlenp 是「in/out」参数：进函数时是调用方 buffer 容量，
// 出函数后被改成实际写入长度。必须在调用原函数**之前**把容量存下来，
// 否则后面的容量判断永远是拿实际长度比，write 会越界。
static int wt_sysctlbyname(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    if (!wt_orig_sysctlbyname) return -1;
    size_t cap = oldlenp ? *oldlenp : 0;
    int r = wt_orig_sysctlbyname(name, oldp, oldlenp, newp, newlen);
    if (r == 0 && name && oldp && oldlenp && strcmp(name, "hw.machine") == 0) {
        const char *fake = WTS_FAKE_MACHINE;
        size_t need = strlen(fake) + 1;
        // 调用方可能只问长度（oldp == NULL），这种情况交给原函数
        if (cap >= need) {
            memcpy(oldp, fake, need);
            *oldlenp = need;
        }
    }
    return r;
}

// uname 的 machine 字段在 utsname 的 offset 1024（5 × 256）。
// 部分第三方库用 uname() 而不是 sysctl，两条都得堵。
static int wt_uname(struct utsname *u) {
    if (!wt_orig_uname) return -1;
    int r = wt_orig_uname(u);
    if (r == 0 && u) {
        strlcpy(u->machine, WTS_FAKE_MACHINE, sizeof(u->machine));
    }
    return r;
}

static int wt_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    if (!wt_orig_sysctl) return -1;
    size_t cap = oldlenp ? *oldlenp : 0;
    int r = wt_orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen);
    if (r == 0 && name && namelen >= 2 && oldp && oldlenp &&
        name[0] == CTL_HW && name[1] == HW_MACHINE) {
        const char *fake = WTS_FAKE_MACHINE;
        size_t need = strlen(fake) + 1;
        if (cap >= need) {
            memcpy(oldp, fake, need);
            *oldlenp = need;
        }
    }
    return r;
}

%ctor {
    @autoreleasepool {
        MSHookFunction((void *)sysctlbyname, (void *)wt_sysctlbyname, (void **)&wt_orig_sysctlbyname);
        MSHookFunction((void *)uname,       (void *)wt_uname,       (void **)&wt_orig_uname);
        MSHookFunction((void *)sysctl,      (void *)wt_sysctl,      (void **)&wt_orig_sysctl);
    }
}
