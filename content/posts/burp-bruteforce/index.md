---
title: "Burp Suite 暴力破解：四种爆破模式与 DVWA 实战"
date: 2026-12-13
draft: true
tags: ["Burp Suite", "暴力破解", "Intruder"]
categories: ["工具"]
description: "Sniper/Battering ram/Pitchfork/Cluster bomb 四种模式的差别，以及 DVWA Brute Force 四级实战。"
---

> 本文仅用于授权靶场、教学与自身安全建设，请勿对未授权目标使用。

## 速览

- 四种 Intruder 模式：Sniper、Battering ram、Pitchfork、Cluster bomb。
- 适用：单参数、同值、一一对应、全组合。
- High 级别 token：Recursive Grep 或 Macro + Session Handling；并发设为 1，加延时。
- 关键：先判断 token 是否一次性，再决定用哪种方式取 token。

---

## 一、bp的四种爆破模式
### （1）sniper 狙击手模式
一般用于已经知道用户名的情况，只爆破密码
核心规则：仅1 组字典；每次只替换一个标记位，其他参数保留原始值；总请求数 = 标记位数量 × 字典行数。

适用场景：单参数爆破（已知账号，只跑密码）；模糊测试（XSS/SQL 注入，逐个测每个参数）；验证码、token、id 单点暴力破解。

### （2）Battering ram 攻城锤
核心规则：仅1 组载荷字典；每次用同一个 payload 同时替换所有标记位；

适用场景：账号密码相同的弱口令探测（如账号密码都是 123456）；Cookie 和请求参数需要同步相同值；统一参数绕过、重复值逻辑漏洞测试。

### （3）Pitchfork 干草叉（音叉）
核心规则：标记位数量 = 载荷集数量（n 个变量配 n 个字典）；按行号一一对应同步替换，不交叉组合；请求总数 = 所有字典中行数最少的那一个。

适用场景：账号密码一一对应字典（如用户名列表 + 配套密码表）；已知固定配对关系，不需要全组合，节省请求量。

### （4）Cluster bomb 集束炸弹
核心规则：标记位数量 = 载荷集数量；全排列交叉组合，所有账号搭配所有密码；总请求数 = 各字典行数相乘（笛卡尔积）。

适用场景：通用登录爆破（未知账号密码，全组合暴力破解）；多参数无固定配对关系，需要遍历全部组合；CTF 登录界面、后台弱口令批量测试。

## 二、DVWA靶场 Brute Force

### (一)Low
开启bp，登录框随便输入账号密码，bp抓包发送到Intruder模块
![图01](images/01.png)

选择要爆破的变量，因为这里我们即不知道账号也不知道密码，所以选择集束炸弹模式，然后为每个变量配置字典，点击开始爆破。

点击length，观察长度不同的payload即为账号密码。（因为如果账号密码错误的话，返回值长度通常都是相同的）
![图02](images/02.png)
这里正确的账号密码是：admin、password

分析一下源码：
```php
<?php
if( isset( $_GET[ 'Login' ] ) ) {
    // Get username
    $user = $_GET[ 'username' ];
    // Get password
    $pass = $_GET[ 'password' ];
    $pass = md5( $pass );
    // Check the database
    $query  = "SELECT * FROM `users` WHERE user = '$user' AND password = '$pass';";
    $result = mysqli_query($GLOBALS["___mysqli_ston"],  $query ) or die( '<pre>' . ((is_object($GLOBALS["___mysqli_ston"])) ? mysqli_error($GLOBALS["___mysqli_ston"]) : (($___mysqli_res = mysqli_connect_error()) ? $___mysqli_res : false)) . '</pre>' );
    if( $result && mysqli_num_rows( $result ) == 1 ) {
        // Get users details
        $row    = mysqli_fetch_assoc( $result );
        $avatar = $row["avatar"];
        // Login successful
        $html .= "<p>Welcome to the password protected area {$user}</p>";
        $html .= "<img src=\"{$avatar}\" />";
    }
    else {
        // Login failed
        $html .= "<pre><br />Username and/or password incorrect.</pre>";
    }
    ((is_null($___mysqli_res = mysqli_close($GLOBALS["___mysqli_ston"]))) ? false : $___mysqli_res);
}
?>
```

基本没有做任何处理，虽然对密码做了MD5加密，但是再用户输入后加密，没啥用，没影响。直接拼接用户输入到数据库，直接拼接服务器内容到前端。存在SQL注入、XSS漏洞，同时使用弱密码可被爆破

### （二）Medium
操作同Low，但是爆破过程中，明显感觉到爆破速度变的很慢，应该是做了登录失败后限制时间才能再次尝试。

源码审计：
```php
<?php
if( isset( $_GET[ 'Login' ] ) ) {
	// Sanitise username input
	$user = $_GET[ 'username' ];
	$user = ((isset($GLOBALS["___mysqli_ston"]) && is_object($GLOBALS["___mysqli_ston"])) ? mysqli_real_escape_string($GLOBALS["___mysqli_ston"],  $user ) : ((trigger_error("[MySQLConverterToo] Fix the mysql_escape_string() call! This code does not work.", E_USER_ERROR)) ? "" : ""));

/*
$GLOBALS：超全局数组,存储**全局域所有变量**
$GLOBALS["___mysqli_ston"]：取出全局数据库连接对象（mysqli 连接句柄）。isset($GLOBALS["___mysqli_ston"])：判断全局是否存在数据库连接。
is_object(值)：内置函数,判断传入内容是不是对象。数据库正常连接时,`___mysqli_ston` 是 mysqli 对象;连接失败则不是对象。
mysqli_real_escape_string(连接句柄, 字符串)：mysqli 原生转义函数。作用：根据数据库字符集,自动转义单引号`'`、双引号`"`、反斜杠`\`等 SQL 特殊字符,**原本用来防御 SQL 注入**。
trigger_error(提示文本, 错误等级)：主动抛出 PHP 错误。第一个参数：报错提示文字。`E_USER_ERROR`：用户级致命错误,抛出后程序直接终止运行
最末尾 `? "" : ""`：三元占位,无论是否抛错,最终都返回空字符串赋值给`$user`
逻辑：数据库连接正常 → 转义;连接异常抛出致命错误,user 赋值为空。
*/
	// Sanitise password input
	$pass = $_GET[ 'password' ];
	$pass = ((isset($GLOBALS["___mysqli_ston"]) && is_object($GLOBALS["___mysqli_ston"])) ? mysqli_real_escape_string($GLOBALS["___mysqli_ston"],  $pass ) : ((trigger_error("[MySQLConverterToo] Fix the mysql_escape_string() call! This code does not work.", E_USER_ERROR)) ? "" : ""));
	$pass = md5( $pass );

	// Check the database
	$query  = "SELECT * FROM `users` WHERE user = '$user' AND password = '$pass';";
	$result = mysqli_query($GLOBALS["___mysqli_ston"],  $query ) or die( '<pre>' . ((is_object($GLOBALS["___mysqli_ston"])) ? mysqli_error($GLOBALS["___mysqli_ston"]) : (($___mysqli_res = mysqli_connect_error()) ? $___mysqli_res : false)) . '</pre>' );

	if( $result && mysqli_num_rows( $result ) == 1 ) {
		// Get users details
		$row    = mysqli_fetch_assoc( $result );
		$avatar = $row["avatar"];

		// Login successful
		$html .= "<p>Welcome to the password protected area {$user}</p>";
		$html .= "<img src=\"{$avatar}\" />";
	}
	else {
		// Login failed
		sleep( 2 );
		$html .= "<pre><br />Username and/or password incorrect.</pre>";
	}

	((is_null($___mysqli_res = mysqli_close($GLOBALS["___mysqli_ston"]))) ? false : $___mysqli_res);
}
?>
```
可以看到，这个代码用了 mysqli 原生转义函数，转义特殊字符，防 SQL 注入。同时判断登录失败加入两秒延迟，用来防止暴力破解。其实如果不是很弱的密码的话，基本上很难破解出来了。

### （三）High

抓包过来，看到token，也就是说每次登录都得携带token，不然服务器端就认为请求非法。这就要搭配一点别的功能了。有两种方案如下：
（1）Recursive Grep 递归提取（快速上手）
这种方法适合已知用户名的情况。
1、首先抓包发送到intruder，选择Pitchfork(干草叉)模式，框选password和token变量。
2、选择变量1，给password配置字典。
3、选择变量2，类型选择Recursive grep（递归提取载荷）。添加token提取规则：切换到settings——>Grep——extract——Add，点击Refetch response 获取服务器的返回包，搜索token，双击选择token中的内容，会自动识别开始、结束位置。然后点击ok。
![图03](images/03.png)

4、关键资源池设置：`Resource pool` 并发数设为 **1**，间隔 100~200ms， 并发 > 1 会导致 Token 错乱、校验失败
![图04](images/04.png)

5、注意要填初始token，这个初始token是服务器返回的那个，可以在第三步Refetch response那儿看到服务器返回的token。

6、成功爆破出来
根据长度字段，密码就是password了，当然还可以看相应包。
![图05](images/05.png)

（2）宏+Session规则
这个配置过程有点儿多，而且遇到了很多问题，这里总结一下。
1：抓 2 个必须的 HTTP 包
一个浏览器访问纯登录页面（无提交表单）：http://192.168.1.141:8080/dvwa/vulnerabilities/brute/。Proxy 拦截到第一条 GET 包，点击 Forward 放行，该包存入 HTTP history，宏专用刷新页面包。
第二次浏览器填写任意账号密码点击 Login 提交，Proxy 拦截第二条 GET 提交包（带 username、password、Login、user_token 四个参数），不要 Forward，留在 Raw 界面，后续发 Intruder 使用，爆破攻击本体包
![图06](images/06.png)

2：创建 Session 会话宏（自动刷新提取 user_token）
Burp 顶部菜单栏点击settings，切换到Sessions标签页
先创建宏，在Macros中点击Add，在请求列表里选中第一步抓到的空白表单 GET 包（不带登录参数的那条）
![图07](images/07.png)
点击 OK 进入宏编辑器，在宏编辑器选中这条 GET 请求，点击【Configure item】，保持默认，点击页面下面的Add，进入新页面
![图08](images/08.png)
Parameter name：user_token
点击 Refetch response，获取返回包，搜索user_token，双击token值，自动匹配。然后一路ok，回到session页面
![图09](images/09.png)

在Session handing rules下点击Add，进入新页面，在下方选择run a macro
![图10](images/10.png)

切换到Scope，上面记得把Intruder勾上，然后下方选择Use suite scope ....n那个，选择第一个也可以。
![图11](images/11.png)

回到session页面，记得把Intruder勾上
![图12](images/12.png)
回到抓包页面，把没有参数那个包加入到scope。也可以两个都加入
![图13](images/13.png)

然后把带参数那个包发送到 Intruder 模块，进行一下配置。如果要爆破一个参数，就选sniper模式，要同时爆破用户名和密码则选择 Cluster bomb 模式（我这里爆破一个参数成功了，但是同时爆破账号密码，不知道为啥失败了，识别不出正确口令）。。。账号密码破解也成功了，把延时设置大一点，比如1000毫秒，单线程

！！！！！！这里很重要
首先进入到 Resource poll这里，设置最大并发数为1，可以设置延时为150-2000毫秒，确保一个包一个正确token，不然会导致后面全是302
![图14](images/14.png)

最后，进入settings，Redirections，Follow redirections：勾选Always
![图15](images/15.png)

搞定了。。。。。
单独破解密码：
![图16](images/16.png)

账号+密码
![图17](images/17.png)

审计代码
```php
<?php
if( isset( $_GET[ 'Login' ] ) ) {
    // Check Anti-CSRF token
    checkToken( $_REQUEST[ 'user_token' ], $_SESSION[ 'session_token' ], 'index.php' );
    //校验token,不一致跳转index.php,终止流程。所以上面出现很多跳转就是因为没有拿到正确的user_token
    // Sanitise username input
    $user = $_GET[ 'username' ];
    $user = stripslashes( $user );//去除字符串转义反斜杠`\`
    $user = ((isset($GLOBALS["___mysqli_ston"]) && is_object($GLOBALS["___mysqli_ston"])) ? mysqli_real_escape_string($GLOBALS["___mysqli_ston"],  $user ) : ((trigger_error("[MySQLConverterToo] Fix the mysql_escape_string() call! This code does not work.", E_USER_ERROR)) ? "" : ""));
    // Sanitise password input
    $pass = $_GET[ 'password' ];
    $pass = stripslashes( $pass );
    $pass = ((isset($GLOBALS["___mysqli_ston"]) && is_object($GLOBALS["___mysqli_ston"])) ? mysqli_real_escape_string($GLOBALS["___mysqli_ston"],  $pass ) : ((trigger_error("[MySQLConverterToo] Fix the mysql_escape_string() call! This code does not work.", E_USER_ERROR)) ? "" : ""));
    $pass = md5( $pass );
    // Check database
    $query  = "SELECT * FROM `users` WHERE user = '$user' AND password = '$pass';";
    $result = mysqli_query($GLOBALS["___mysqli_ston"],  $query ) or die( '<pre>' . ((is_object($GLOBALS["___mysqli_ston"])) ? mysqli_error($GLOBALS["___mysqli_ston"]) : (($___mysqli_res = mysqli_connect_error()) ? $___mysqli_res : false)) . '</pre>' );

    if( $result && mysqli_num_rows( $result ) == 1 ) {
        // Get users details
        $row    = mysqli_fetch_assoc( $result );
        $avatar = $row["avatar"];
        // Login successful
        $html .= "<p>Welcome to the password protected area {$user}</p>";
        $html .= "<img src=\"{$avatar}\" />";
    }
    else {
        // Login failed
        sleep( rand( 0, 3 ) );
        $html .= "<pre><br />Username and/or password incorrect.</pre>";
    }
    ((is_null($___mysqli_res = mysqli_close($GLOBALS["___mysqli_ston"]))) ? false : $___mysqli_res);
}
// Generate Anti-CSRF token
generateSessionToken();//生成新token
?>
```

### （四）impossible

看一下正确安全无漏洞的代码是怎么写的
```php
<?php
if( isset( $_POST[ 'Login' ] ) && isset ($_POST['username']) && isset ($_POST['password']) ) {
    // Check Anti-CSRF token
    checkToken( $_REQUEST[ 'user_token' ], $_SESSION[ 'session_token' ], 'index.php' );
    /* 接收前端提交 token,与服务端 Session 存储 token 比对;校验通过后销毁旧 token,页面末尾`generateSessionToken()`生成全新 token;一次性 Token,不可复用,完全防御 CSRF 跨站请求伪造;无有效 token 直接跳转首页,终止登录流程;每次发包必须先刷新页面获取新 token,Burp 只能使用Session 宏 实现动态刷新,无法简单 Recursive Grep,爆破门槛大幅提升。
  */
    // Sanitise username input
    $user = $_POST[ 'username' ];
    $user = stripslashes( $user );
    $user = ((isset($GLOBALS["___mysqli_ston"]) && is_object($GLOBALS["___mysqli_ston"])) ? mysqli_real_escape_string($GLOBALS["___mysqli_ston"],  $user ) : ((trigger_error("[MySQLConverterToo] Fix the mysql_escape_string() call! This code does not work.", E_USER_ERROR)) ? "" : ""));

    // Sanitise password input
    $pass = $_POST[ 'password' ];
    $pass = stripslashes( $pass );
    $pass = ((isset($GLOBALS["___mysqli_ston"]) && is_object($GLOBALS["___mysqli_ston"])) ? mysqli_real_escape_string($GLOBALS["___mysqli_ston"],  $pass ) : ((trigger_error("[MySQLConverterToo] Fix the mysql_escape_string() call! This code does not work.", E_USER_ERROR)) ? "" : ""));
    $pass = md5( $pass );

    // Default values
    $total_failed_login = 3;
    $lockout_time       = 15;
    $account_locked     = false;

    // Check the database (Check user information)
    $data = $db->prepare( 'SELECT failed_login, last_login FROM users WHERE user = (:user) LIMIT 1;' );
    $data->bindParam( ':user', $user, PDO::PARAM_STR );
    $data->execute();
    $row = $data->fetch();
    //PDO预处理语句完全消除 SQL 注入风险,比 mysqli_real_escape_string 更安全稳定,不受字符集、转义遗漏影响。

    // Check to see if the user has been locked out.
    if( ( $data->rowCount() == 1 ) && ( $row[ 'failed_login' ] >= $total_failed_login ) )  {
        // User locked out.  Note, using this method would allow for user enumeration!
        //$html .= "<pre><br />This account has been locked due to too many incorrect logins.</pre>";
        // Calculate when the user would be allowed to login again
        $last_login = strtotime( $row[ 'last_login' ] );
        $timeout    = $last_login + ($lockout_time * 60);
        $timenow    = time();

        /*
        print "The last login was: " . date ("h:i:s", $last_login) . "<br />";
        print "The timenow is: " . date ("h:i:s", $timenow) . "<br />";
        print "The timeout is: " . date ("h:i:s", $timeout) . "<br />";
        */

        // Check to see if enough time has passed, if it hasn't locked the account
        if( $timenow < $timeout ) {
            $account_locked = true;
            // print "The account is locked<br />";
        }
    }

    // Check the database (if username matches the password)
    $data = $db->prepare( 'SELECT * FROM users WHERE user = (:user) AND password = (:password) LIMIT 1;' );
    $data->bindParam( ':user', $user, PDO::PARAM_STR);
    $data->bindParam( ':password', $pass, PDO::PARAM_STR );
    $data->execute();
    $row = $data->fetch();

    // If its a valid login...
    if( ( $data->rowCount() == 1 ) && ( $account_locked == false ) ) {
        // Get users details
        $avatar       = $row[ 'avatar' ];
        $failed_login = $row[ 'failed_login' ];
        $last_login   = $row[ 'last_login' ];

        // Login successful
        $html .= "<p>Welcome to the password protected area <em>{$user}</em></p>";
        $html .= "<img src=\"{$avatar}\" />";

        // Had the account been locked out since last login?
        if( $failed_login >= $total_failed_login ) {
            $html .= "<p><em>Warning</em>: Someone might of been brute forcing your account.</p>";
            $html .= "<p>Number of login attempts: <em>{$failed_login}</em>.<br />Last login attempt was at: <em>{$last_login}</em>.</p>";
        }

        // Reset bad login count
        $data = $db->prepare( 'UPDATE users SET failed_login = "0" WHERE user = (:user) LIMIT 1;' );
        $data->bindParam( ':user', $user, PDO::PARAM_STR );
        $data->execute();
    } else {
        // Login failed
        sleep( rand( 2, 4 ) );
        // Give the user some feedback
        $html .= "<pre><br />Username and/or password incorrect.<br /><br/>Alternative, the account has been locked because of too many failed logins.<br />If this is the case, <em>please try again in {$lockout_time} minutes</em>.</pre>";

        // Update bad login count
        $data = $db->prepare( 'UPDATE users SET failed_login = (failed_login + 1) WHERE user = (:user) LIMIT 1;' );
        $data->bindParam( ':user', $user, PDO::PARAM_STR );
        $data->execute();
    }
    // Set the last login time
    $data = $db->prepare( 'UPDATE users SET last_login = now() WHERE user = (:user) LIMIT 1;' );
    $data->bindParam( ':user', $user, PDO::PARAM_STR );
    $data->execute();
}

// Generate Anti-CSRF token
generateSessionToken();
?>
```

## 总结
学到了 burp suite 的几种爆破方式及适用场景，sniper适用于简单破解一个参数。Pitchfork 音叉模式，按行对应，第N行用户名匹配第N行密码，不交叉，适用于固定用户名+动态CSRF Token 爆破（搭配Recursive Grep场景）。Cluster bomb 集束炸弹模式，两两组合，适用于同时爆破用户名 + 密码双字典（无固定账号，全组合遍历）；多参数未知、需要穷尽所有组合的爆破场景； DVWA High 等级搭配 Session 宏，批量枚举账号密码。
