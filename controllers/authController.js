const jwt = require("jsonwebtoken");
const User = require("../models/User");
const bcrypt = require('bcryptjs');


async function registerUser(req, res){

    try {
        const name  = req.body.name;
        const email = req.body.email;
        const password = req.body.password;

        //1.  checking all above are send by user
        if(!name || !email || !password ){
            return res.status(400).json({
                success: false,
                message: 'Please provide name, email, and password'
            })
        }

        // 2. check if this email is already registered
        const exitingUser = await User.findOne({email:email});
        if(exitingUser) {
            return res.status(400).json({
                success:false,
                message:'User already exits with this email'
            });
        }

        //3. save new user to mongodb (User.js hashes password automatically)
        const user = await User.create({
            name: name,
            email:email,
            password:password
        })
    
        // 4. Create a JWT token for the new User
        const token = jwt.sign(
            {
                id:user._id, 
                role:user.role
            },
            process.env.JWT_SECRET,
            {expiresIn:'7d'}
        );

        // 5. send success response (without an password)
        return res.status(201).json({
            success:true,
            message:'User Registered Successfully',
            token:token,
            user:{
                id:user._id,
                name:user.name,
                email:user.email,
                role:user.role
            }
        });

    } catch (error){
        return res.status(500).json({
            success:false,
            message:'Server error during registration',
            error: error.message
        });
    }
}

// @desc    Login existing user & return JWT token
// @route   POST /api/auth/login
async function loginUser(req, res) {
  try {
    const email = req.body.email;
    const password = req.body.password;

    // 1. Check that email and password were sent
    if (!email || !password) {
      return res.status(400).json({
        success: false,
        message: 'Please provide email and password'
      });
    }

    // 2. Find user in MongoDB by email
    const user = await User.findOne({ email: email });
    if (!user) {
      return res.status(401).json({
        success: false,
        message: 'Invalid email or password'
      });
    }

    // 3. Compare entered password with stored hashed password
    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
      return res.status(401).json({
        success: false,
        message: 'Invalid email or password'
      });
    }

    // 4. Passwords matched — create a JWT token
    const token = jwt.sign(
      { id: user._id, role: user.role },
      process.env.JWT_SECRET,
      { expiresIn: '7d' }
    );

    // 5. Send success response (without password)
    return res.status(200).json({
      success: true,
      message: 'Login successful',
      token: token,
      user: {
        id: user._id,
        name: user.name,
        email: user.email,
        role: user.role
      }
    });

  } catch (error) {
    return res.status(500).json({
      success: false,
      message: 'Server error during login',
      error: error.message
    });
  }
}

async function getMe(req, res) {
  try {
    if (!req.user) {
      return res.status(404).json({
        success: false,
        message: 'User not found'
      });
    } else {
      return res.status(200).json({
        success: true,
        user: req.user
      });
    }
  } catch (error) {
    return res.status(500).json({
      success: false,
      message: 'Server error',
      error: error.message
    });
  }
}
    
module.exports = {
    registerUser: registerUser,
    loginUser: loginUser,
    getMe: getMe
};