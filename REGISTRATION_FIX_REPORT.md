# Registration & Login System Fix Report (2025-12-11)

## 1. Problem Synopsis

Following the initial security audit, it was reported that new users could not be registered. The investigation confirmed that the registration process was non-functional due to a combination of a buggy SQL query and multiple critical security vulnerabilities.

This report details the root cause analysis and the steps taken to create a functional and secure registration and login workflow.

---

## 2. Analysis and Remediation

The issues were primarily located in `regin.php` (the registration processing script) and required a corresponding fix in `login.php` to ensure compatibility.

### 2.1. Registration Logic (`regin.php`)

This file contained four major issues that prevented registration and exposed the system to attack.

#### **Issue 1: Faulty SQL INSERT Query**

The `INSERT` query was failing silently. It attempted to insert an empty string `''` into the primary key column (`no`), which is typically an auto-incrementing integer field. This caused the database to reject the query. Furthermore, it did not specify column names, making it fragile.

#### **Issue 2: SQL Injection**

All user-provided data (`studid`, `name`, etc.) was inserted directly into the query strings, making it trivial for an attacker to compromise the database.

#### **Issue 3: Plaintext Passwords**

The script stored user passwords in the database without any hashing or encryption. This is a critical security failure.

#### **Issue 4: Broken Access Control**

The script did not check if the logged-in user was an administrator, allowing any user to register new accounts, including other administrators.

*   **Vulnerable Code in `regin.php`:**
    
    ```php
    $studid = $_POST['studid']; 
    $name = $_POST['name']; 
    // ... (other variables) ...

    // Vulnerable to SQLi, plaintext password, faulty INSERT
    mysqli_query($conn, "INSERT INTO login VALUES ('','{$studid}', '{$name}', '{$passwd}','{$courseid}','','{$usrlevel}')");

    header("location:registra.php"); // No feedback on failure
    ```

*   **Fix Applied to `regin.php`:**
    
    The entire processing block was rewritten to solve all four issues simultaneously.
    
    1.  An **authorization check** for admin level (`$user_level != 0`) was added at the top.
    2.  Both the `SELECT` (to check for duplicates) and the `INSERT` queries were converted to use **prepared statements** to prevent SQL injection.
    3.  The `INSERT` query now explicitly names the columns and allows the database to auto-increment the primary key.
    4.  The password is now securely hashed using `password_hash()`.
    5.  Error messages were improved to provide feedback to the administrator.
    
    ```php
    // --- Start of new code in regin.php ---
    if ($user_level != 0) {
        header("location: indexmember.php");
        exit();
    }
    // ... (variable assignments) ...

    // Prepared statement to check for existing user
    $stmt = mysqli_prepare($conn, "SELECT studid FROM login WHERE studid=?");
    mysqli_stmt_bind_param($stmt, "s", $studid);
    mysqli_stmt_execute($stmt);
    $query = mysqli_stmt_get_result($stmt);

	if (mysqli_num_rows($query) == 0){
        // HASH the password
        $hashed_password = password_hash($passwd, PASSWORD_DEFAULT);

    	// PREPARED STATEMENT for INSERT (columns named, no primary key)
        $stmt = mysqli_prepare($conn, "INSERT INTO login (studid, namastud, passwd, course, level) VALUES (?, ?, ?, ?, ?)");
        mysqli_stmt_bind_param($stmt, "ssssi", $studid, $name, $hashed_password, $courseid, $usrlevel);
        
        if(mysqli_stmt_execute($stmt)) {
            $error_msg = 'User ' . htmlspecialchars($studid) . ' has been successfully registered.';
        } // ...
    }
    // --- End of new code ---
    ```

### 2.2. Login Logic (`login.php`)

The introduction of password hashing in `regin.php` required updating the login script to correctly verify passwords.

*   **Problem:** The original script compared the plaintext password from the form directly against the (now hashed) password in the database, causing all login attempts to fail.
*   **Vulnerable / Outdated Code in `login.php`:**
    
    ```php
    // This query attempts to find a user where both username and plaintext password match
    $sql="SELECT no,level FROM login WHERE studid=? and passwd=?";
    $stmt = mysqli_prepare($conn, $sql);
    mysqli_stmt_bind_param($stmt, "ss", $myusername, $mypassword);
    ```
    
*   **Fix Applied to `login.php`:**
    
    The logic was changed to fetch the user by their username first, and then use `password_verify()` to compare the submitted password against the stored hash.
    
    ```php
    // --- Start of new code in login.php ---
    // 1. Fetch user by username only
    $sql = "SELECT studid, passwd, level FROM login WHERE studid=?";
    $stmt = mysqli_prepare($conn, $sql);
    mysqli_stmt_bind_param($stmt, "s", $myusername);
    mysqli_stmt_execute($stmt);
    $result = mysqli_stmt_get_result($stmt);
    $row = mysqli_fetch_array($result, MYSQLI_ASSOC);

    // 2. Verify password hash and then log in
    if ($row && password_verify($mypassword, $row['passwd'])) {
        // ... (session creation logic) ...
    } else {
        $error = "Your Login Name or Password is invalid";
    }
    // --- End of new code ---
    ```

---

## 3. Summary of Changes

*   **Functionality Restored:** The user registration process is now functional.
*   **SQL Injection Fixed:** All queries in the registration/login workflow now use prepared statements.
*   **Password Security:** Passwords are now securely hashed in the database using modern standards.
*   **Login Updated:** The login script correctly verifies hashed passwords.
*   **Authorization Enforced:** Only administrators can register new users.
*   **User Feedback:** The registration page now provides clear success or failure messages.

The registration and login systems are now significantly more secure and robust.
