require('dotenv').config();

const express = require('express');
const { MongoClient, ObjectId } = require('mongodb');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const app = express();
const bodyParser = require('body-parser');
const port = process.env.PORT || 3000;
const MONGO_URI = process.env.MONGO_URI;
const JWT_SECRET = process.env.JWT_SECRET || 'your-secret-key'; // Add this to your .env file

//Middleware
app.use(cors());
app.use(express.json());

// Add logging middleware to debug requests
app.use((req, res, next) => {
  console.log(`${new Date().toISOString()} - ${req.method} ${req.path}`);
  console.log('Headers:', req.headers);
  console.log('Body:', req.body);
  next();
});


let client, db;

//Define collections
let usersCollection, appliancesCollection, ordersCollection, paymentsCollection, reviewsCollection;

// Temporary in-memory storage for testing (fallback when MongoDB is not available)
let tempUsers = [];

async function connectToDatabase(){
  try{
    if(!MONGO_URI){
      throw new Error('MongoDB URI is not defined in environment variables')
    }
    
    // MongoDB connection options for Atlas
    const options = {
      serverSelectionTimeoutMS: 30000,
      socketTimeoutMS: 45000,
      connectTimeoutMS: 30000,
      maxPoolSize: 10,
      minPoolSize: 5,
      maxIdleTimeMS: 30000
    };
    
    console.log('🔄 Connecting to MongoDB Atlas...');
    console.log('📡 Connection URI:', MONGO_URI.replace(/:([^@]+)@/, ':****@')); // Hide password
    
    client = new MongoClient(MONGO_URI, options);
    
    console.log('⏳ Establishing connection...');
    await client.connect();
    
    console.log('🏓 Testing connection with ping...');
    await client.db('admin').command({ ping: 1 });
    
    console.log('✅ MongoDB Atlas connection successful!');

    //get database instance
    db= client.db('HalfSec');
    console.log('Using database:', db.databaseName);

    //Initialize collections
    usersCollection = db.collection('Users');
    appliancesCollection = db.collection('Payment Management');
    ordersCollection = db.collection('Order Management');
    paymentsCollection = db.collection('Payment & Shipment');
    reviewsCollection = db.collection('Review & Rating');

    // Create indexes


  } catch (error){
    console.error('❌ CRITICAL: Failed to connect to MongoDB Atlas');
    console.error('Error:', error.message);
    console.error('Connection string:', MONGO_URI ? MONGO_URI.replace(/:([^@]+)@/, ':****@') : 'NOT DEFINED');
    console.log('\n💡 Required fixes:');
    console.log('1. Verify internet connection');
    console.log('2. Check MongoDB Atlas credentials');
    console.log('3. Verify IP whitelist in MongoDB Atlas (add 0.0.0.0/0 for testing)');
    console.log('4. Ensure MongoDB cluster is running');
    console.log('\n🚫 Server will NOT start without database connection');
    throw error; // MUST connect to MongoDB - no fallback allowed
  }
}

// Helper function to validate email format
const isValidEmail = (email) => {
  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  return emailRegex.test(email);
};

// Helper function to validate password strength
const isStrongPassword = (password) => {
  return password.length >= 6;
};

// Generate JWT Token
const generateToken = (userId, email) => {
  return jwt.sign(
    { userId: userId, email: email },
    JWT_SECRET,
    { expiresIn: '24h' }
  );
};

// Middleware to verify JWT token
const verifyToken = (req, res, next) => {
  const token = req.headers.authorization?.split(' ')[1]; // Bearer TOKEN
  
  if (!token) {
    return res.status(401).json({ error: 'Access token required' });
  }
  
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch (error) {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
};

// Admin authentication middleware
const verifyAdmin = async (req, res, next) => {
  try {
    if (!req.user) {
      return res.status(401).json({ error: 'Authentication required' });
    }

    // Check if user is admin by email (you can enhance this later)
    const adminEmails = ['admin@halfsec.com', 'yanni@halfsec.com'];
    
    if (adminEmails.includes(req.user.email)) {
      req.user.isAdmin = true;
      next();
    } else {
      return res.status(403).json({ error: 'Admin access required' });
    }
  } catch (error) {
    return res.status(500).json({ error: 'Server error during admin verification' });
  }
};

// Enhanced authentication middleware with user data fetching
const authenticateToken = async (req, res, next) => {
  const token = req.headers.authorization?.split(' ')[1]; // Bearer TOKEN
  
  if (!token) {
    return res.status(401).json({ error: 'Access token required' });
  }
  
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    
    // Fetch user data from database to get admin status
    const user = await usersCollection.findOne({ _id: new ObjectId(decoded.userId) });
    
    if (!user) {
      return res.status(401).json({ error: 'User not found' });
    }

    // Check if user is admin by email or admin field
    const adminEmails = ['admin@halfsec.com', 'yanni@halfsec.com'];
    const isAdmin = adminEmails.includes(user.email) || user.isAdmin === true;
    
    req.user = {
      userId: decoded.userId,
      email: decoded.email,
      isAdmin: isAdmin,
      userData: user
    };
    
    next();
  } catch (error) {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
};


// --- USERS ---

// User Signup (Full Database Integration)
app.post('/api/signup', async (req, res) => {
  console.log('=== SIGNUP REQUEST RECEIVED ===');
  console.log('Request body:', req.body);
  
  try {
    const { firstName, lastName, email, password } = req.body;

    // Validation
    if (!firstName || !lastName || !email || !password) {
      console.log('Validation failed: Missing fields');
      return res.status(400).json({ error: 'All fields are required' });
    }

    if (!isValidEmail(email)) {
      console.log('Validation failed: Invalid email');
      return res.status(400).json({ error: 'Invalid email format' });
    }

    if (!isStrongPassword(password)) {
      console.log('Validation failed: Password too short');
      return res.status(400).json({ error: 'Password must be at least 6 characters long' });
    }

    // Check if user already exists
    let existingUser;
    if (usersCollection) {
      console.log('Checking for existing user in MongoDB...');
      existingUser = await usersCollection.findOne({ email: email.toLowerCase() });
    } else {
      console.log('Checking for existing user in memory...');
      existingUser = tempUsers.find(user => user.email === email.toLowerCase());
    }
    
    if (existingUser) {
      console.log('User already exists');
      return res.status(409).json({ error: 'User with this email already exists' });
    }

    // Hash password
    console.log('Hashing password...');
    const saltRounds = 10;
    const hashedPassword = await bcrypt.hash(password, saltRounds);

    // Create user object
    const newUser = {
      firstName: firstName.trim(),
      lastName: lastName.trim(),
      email: email.toLowerCase().trim(),
      password: hashedPassword,
      createdAt: new Date(),
      updatedAt: new Date()
    };

    let userId;
    if (usersCollection) {
      console.log('Saving user to MongoDB...');
      const result = await usersCollection.insertOne(newUser);
      userId = result.insertedId;
      console.log('✅ User saved to MongoDB with ID:', userId);
    } else {
      console.log('Saving user to memory...');
      userId = Date.now().toString();
      newUser._id = userId;
      tempUsers.push(newUser);
      console.log('⚠️ User saved to memory (temporary)');
    }

    // Generate JWT token
    const token = generateToken(userId, email);

    // Check if user is admin
    const adminEmails = ['admin@halfsec.com', 'yanni@halfsec.com'];
    const isAdmin = adminEmails.includes(email) || newUser.isAdmin === true;

    // Return success response (don't return password)
    res.status(201).json({
      message: 'User created successfully',
      token: token,
      user: {
        id: userId,
        firstName: newUser.firstName,
        lastName: newUser.lastName,
        email: newUser.email,
        isAdmin: isAdmin
      }
    });

  } catch (error) {
    console.error('=== SIGNUP ERROR ===');
    console.error('Error details:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// User Login
app.post('/api/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    // Validation
    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required' });
    }

    // Find user by email
    let user;
    if (usersCollection) {
      // Use MongoDB if available
      user = await usersCollection.findOne({ email: email.toLowerCase() });
    } else {
      // Use in-memory storage
      user = tempUsers.find(u => u.email === email.toLowerCase());
    }
    
    if (!user) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    // Verify password
    const isValidPassword = await bcrypt.compare(password, user.password);
    if (!isValidPassword) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    // Generate JWT token
    const token = generateToken(user._id, user.email);

    // Check if user is admin
    const adminEmails = ['admin@halfsec.com', 'yanni@halfsec.com'];
    const isAdmin = adminEmails.includes(user.email) || user.isAdmin === true;

    // Return success response
    res.status(200).json({
      message: 'Login successful',
      token: token,
      user: {
        id: user._id,
        firstName: user.firstName,
        lastName: user.lastName,
        email: user.email,
        isAdmin: isAdmin
      }
    });

  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Get current user (protected route)
app.get('/api/user', verifyToken, async (req, res) => {
  try {
    const user = await usersCollection.findOne(
      { _id: new ObjectId(req.user.userId) },
      { projection: { password: 0 } } // Exclude password from response
    );

    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    res.status(200).json({ user });
  } catch (error) {
    console.error('Get user error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

app.get('/api/users', (req, res) => res.status(501).json({ error: 'GET /users not implemented' }));
app.post('/api/users', (req, res) => res.status(501).json({ error: 'POST /users not implemented' }));
app.post('/api/users/login', (req, res) => res.status(501).json({ error: 'POST /users/login not implemented' }));

// --- APPLIANCES ---

// Get all appliances (with optional category filter)
app.get('/api/appliances', async (req, res) => {
  try {
    const { category } = req.query;
    
    let query = {};
    if (category) {
      query.category = category;
    }

    // Comprehensive appliances catalog featuring brands from the HalfSec catalog
    const sampleAppliances = [
      // SAMSUNG Appliances
      {
        _id: '1',
        name: 'Samsung French Door Refrigerator',
        description: 'Energy-efficient 28 cu. ft. French door refrigerator with water and ice dispenser.',
        category: 'Refrigerators',
        price: 34999.99,
        image: '/images/download(Fridge2).jpeg',
        brand: 'SAMSUNG',
        model: 'RF28R7351SG',
        features: ['Energy Star Certified', 'Water & Ice Dispenser', 'LED Lighting', 'Twin Cooling Plus'],
        inStock: true
      },
      {
        _id: '2',
        name: 'Samsung Smart Washing Machine',
        description: 'AI-powered 5.0 cu. ft. front load washer with SmartThings connectivity.',
        category: 'Washing Machines',
        price: 23999.99,
        image: '/images/Washing Machine.webp',
        brand: 'SAMSUNG',
        model: 'WF50R8500AV',
        features: ['AI Smart Dial', 'Steam Sanitize', 'SmartThings App', 'Super Speed Wash'],
        inStock: true
      },
      {
        _id: '3',
        name: 'Samsung 4K Smart TV',
        description: '65" QLED 4K Smart TV with Quantum Processor and HDR10+.',
        category: 'TVs & Entertainment',
        price: 32999.99,
        image: '/images/images (3).jpeg',
        brand: 'SAMSUNG',
        model: 'QN65Q70TAFXZA',
        features: ['QLED Technology', 'Quantum Processor', 'HDR10+', 'Smart TV Platform'],
        inStock: true
      },

      // LG Appliances
      {
        _id: '4',
        name: 'LG InstaView Refrigerator',
        description: 'Smart French door refrigerator with InstaView Door-in-Door technology.',
        category: 'Refrigerators',
        price: 39999.99,
        image: '/images/images (4).jpeg',
        brand: 'LG',
        model: 'LRFVS3006S',
        features: ['InstaView Technology', 'Door-in-Door', 'Smart Diagnosis', 'Energy Star'],
        inStock: true
      },
      {
        _id: '5',
        name: 'LG TurboWash Washing Machine',
        description: 'High-efficiency 4.5 cu. ft. front load washer with TurboWash technology.',
        category: 'Washing Machines',
        price: 16999.99,
        image: '/images/images (washingMachin2).jpeg',
        brand: 'LG',
        model: 'WM3900HWA',
        features: ['TurboWash Technology', 'Steam Clean', 'Smart Diagnosis', 'ENERGY STAR'],
        inStock: true
      },
      {
        _id: '6',
        name: 'LG OLED Smart TV',
        description: '55" OLED 4K Smart TV with perfect blacks and infinite contrast.',
        category: 'TVs & Entertainment',
        price: 27999.99,
        image: '/images/images (5).jpeg',
        brand: 'LG',
        model: 'OLED55C1PUB',
        features: ['OLED Display', 'Dolby Vision', 'webOS Smart Platform', 'Gaming Mode'],
        inStock: true
      },

      // BEKO Appliances
      {
        _id: '7',
        name: 'Beko Counter Depth Refrigerator',
        description: 'Modern counter-depth refrigerator with advanced cooling technology.',
        category: 'Refrigerators',
        price: 25999.99,
        image: '/images/images (4).jpeg',
        brand: 'beko',
        model: 'BFFD3626SS',
        features: ['Counter Depth Design', 'Active Fresh Blue Light', 'NeoFrost Technology', 'Fast Freeze'],
        inStock: true
      },
      {
        _id: '8',
        name: 'Beko Dishwasher',
        description: 'Energy-efficient built-in dishwasher with multiple wash programs.',
        category: 'Dishwashers',
        price: 11999.99,
        image: '/images/images (3).jpeg',
        brand: 'beko',
        model: 'DDT25401X',
        features: ['Energy Efficient', 'Multiple Programs', 'Quiet Operation', 'Stainless Steel'],
        inStock: true
      },

      // BOSCH Appliances
      {
        _id: '9',
        name: 'Bosch Series 8 Washing Machine',
        description: 'Premium front-load washer with EcoSilence Drive and AllergyPlus.',
        category: 'Washing Machines',
        price: 22999.99,
        image: '/images/Washing Machine.webp',
        brand: 'BOSCH',
        model: 'WAW285H2UC',
        features: ['EcoSilence Drive', 'AllergyPlus', 'SpeedPerfect', 'Home Connect'],
        inStock: true
      },
      {
        _id: '10',
        name: 'Bosch 800 Series Dishwasher',
        description: 'Ultra-quiet dishwasher with MyWay rack and CrystalDry technology.',
        category: 'Dishwashers',
        price: 24999.99,
        image: '/images/images (3).jpeg',
        brand: 'BOSCH',
        model: 'SHPM88Z75N',
        features: ['MyWay 3rd Rack', 'CrystalDry Technology', '42 dBA Quiet', 'Home Connect'],
        inStock: true
      },

      // Dyson Appliances
      {
        _id: '11',
        name: 'Dyson V15 Detect Vacuum',
        description: 'Advanced cordless vacuum with laser dust detection and intelligent suction.',
        category: 'Small Appliances',
        price: 13999.99,
        image: '/images/images (Sm).jpeg',
        brand: 'dyson',
        model: 'V15 Detect',
        features: ['Laser Dust Detection', 'Intelligent Suction', 'LCD Screen', 'Up to 60min Runtime'],
        inStock: true
      },
      {
        _id: '12',
        name: 'Dyson Pure Cool Air Purifier',
        description: 'Smart air purifier and fan with HEPA filtration and app control.',
        category: 'Air Conditioners',
        price: 9999.99,
        image: '/images/AirC.avif',
        brand: 'dyson',
        model: 'TP04',
        features: ['HEPA Filtration', 'Real-time Air Quality', 'App Control', '350° Oscillation'],
        inStock: true
      },

      // Midea Appliances
      {
        _id: '13',
        name: 'Midea French Door Refrigerator',
        description: 'Spacious French door refrigerator with dual ice makers and smart features.',
        category: 'Refrigerators',
        price: 31999.99,
        image: '/images/download(Fridge2).jpeg',
        brand: 'Midea',
        model: 'MRF18B4AST',
        features: ['Dual Ice Makers', 'Smart Control', 'Energy Efficient', 'Adjustable Shelves'],
        inStock: true
      },
      {
        _id: '14',
        name: 'Midea Portable Air Conditioner',
        description: '12,000 BTU portable AC with dehumidifier and smart connectivity.',
        category: 'Air Conditioners',
        price: 8499.99,
        image: '/images/AirC.avif',
        brand: 'Midea',
        model: 'MAP12S1TBL',
        features: ['12,000 BTU Cooling', 'Built-in Dehumidifier', 'Smart Control', 'Easy Installation'],
        inStock: true
      },

      // Hisense Appliances
      {
        _id: '15',
        name: 'Hisense 4K Android TV',
        description: '75" 4K Android TV with Dolby Vision and built-in Google Assistant.',
        category: 'TVs & Entertainment',
        price: 16999.99,
        image: '/images/images (5).jpeg',
        brand: 'Hisense',
        model: '75A6G',
        features: ['4K HDR', 'Android TV', 'Dolby Vision', 'Google Assistant'],
        inStock: true
      },
      {
        _id: '16',
        name: 'Hisense Chest Freezer',
        description: '7.0 cu. ft. chest freezer with adjustable temperature and lock.',
        category: 'Refrigerators',
        price: 5699.99,
        image: '/images/images (4).jpeg',
        brand: 'Hisense',
        model: 'FC70D6BWE',
        features: ['7.0 Cu. Ft. Capacity', 'Adjustable Temperature', 'Security Lock', 'Energy Star'],
        inStock: true
      },

      // DEFY Appliances
      {
        _id: '17',
        name: 'DEFY Side-by-Side Refrigerator',
        description: 'Large capacity side-by-side refrigerator with water and ice dispenser.',
        category: 'Refrigerators',
        price: 29999.99,
        image: '/images/download(Fridge2).jpeg',
        brand: 'DEFY',
        model: 'DFF443',
        features: ['Side-by-Side Design', 'Water & Ice Dispenser', 'LED Lighting', 'Multi-Air Flow'],
        inStock: true
      },
      {
        _id: '18',
        name: 'DEFY Top Load Washing Machine',
        description: '13kg top load washing machine with multiple wash programs.',
        category: 'Washing Machines',
        price: 10999.99,
        image: '/images/images (washingMachin2).jpeg',
        brand: 'DEFY',
        model: 'DTL147',
        features: ['13kg Capacity', 'Multiple Programs', 'Delay Start', 'Auto Balance'],
        inStock: true
      },

      // SKYWORTH Appliances
      {
        _id: '19',
        name: 'SKYWORTH 4K Smart TV',
        description: '65" 4K Android TV with voice remote and premium sound.',
        category: 'TVs & Entertainment',
        price: 12999.99,
        image: '/images/images (3).jpeg',
        brand: 'SKYWORTH',
        model: '65SUC9500',
        features: ['4K HDR', 'Android TV', 'Voice Remote', 'Dolby Audio'],
        inStock: true
      },

      // KIC Appliances
      {
        _id: '20',
        name: 'KIC Built-in Oven',
        description: 'Multi-function built-in oven with convection and grill features.',
        category: 'Small Appliances',
        price: 16999.99,
        image: '/images/kitchenA.webp',
        brand: 'KIC',
        model: 'KIC715ME',
        features: ['Multi-Function', 'Convection Cooking', 'Grill Function', 'Timer Control'],
        inStock: true
      },

      // PHILIPS Appliances
      {
        _id: '21',
        name: 'PHILIPS Air Fryer XL',
        description: 'Extra large air fryer with Rapid Air technology for healthier cooking.',
        category: 'Small Appliances',
        price: 5599.99,
        image: '/images/kitchenA.webp',
        brand: 'PHILIPS',
        model: 'HD9270/96',
        features: ['Rapid Air Technology', '4.1L Capacity', 'Digital Display', 'Dishwasher Safe'],
        inStock: true
      },
      {
        _id: '22',
        name: 'PHILIPS Sonicare Toothbrush',
        description: 'Electric toothbrush with smart sensors and app connectivity.',
        category: 'Small Appliances',
        price: 3799.99,
        image: '/images/images (Sm).jpeg',
        brand: 'PHILIPS',
        model: 'HX9690/05',
        features: ['Smart Sensors', 'App Connectivity', 'Multiple Modes', '2-Week Battery'],
        inStock: true
      },

      // TCL Appliances
      {
        _id: '23',
        name: 'TCL 6-Series QLED TV',
        description: '65" QLED 4K TV with Mini-LED backlight and gaming features.',
        category: 'TVs & Entertainment',
        price: 1199.99,
        image: '/images/images (5).jpeg',
        brand: 'TCL',
        model: '65R635',
        features: ['QLED Technology', 'Mini-LED Backlight', 'Gaming Mode', 'Roku TV'],
        inStock: true
      },

      // SONY Appliances
      {
        _id: '24',
        name: 'SONY BRAVIA XR TV',
        description: '75" BRAVIA XR 4K TV with Cognitive Processor and Google TV.',
        category: 'TVs & Entertainment',
        price: 2299.99,
        image: '/images/images (3).jpeg',
        brand: 'SONY',
        model: 'XR75X90J',
        features: ['Cognitive Processor XR', 'Full Array LED', 'Google TV', 'Perfect for PS5'],
        inStock: true
      },

      // JBL Audio
      {
        _id: '25',
        name: 'JBL Bar 9.1 Soundbar',
        description: 'Wireless Dolby Atmos soundbar with detachable surround speakers.',
        category: 'TVs & Entertainment',
        price: 16999.99,
        image: '/images/images (Sm).jpeg',
        brand: 'JBL',
        model: 'BAR910',
        features: ['Dolby Atmos', 'Detachable Speakers', 'Wireless Subwoofer', '820W Power'],
        inStock: true
      },

      // XBOX Gaming
      {
        _id: '26',
        name: 'XBOX Series X Console',
        description: 'Next-generation gaming console with 4K gaming and Quick Resume.',
        category: 'TVs & Entertainment',
        price: 9299.99,
        image: '/images/images (5).jpeg',
        brand: 'XBOX',
        model: 'Series X',
        features: ['4K Gaming', 'Quick Resume', '1TB SSD', 'Smart Delivery'],
        inStock: true
      },

      // Bennett Read Appliances
      {
        _id: '27',
        name: 'Bennett Read Microwave',
        description: 'Countertop microwave with sensor cooking and multiple power levels.',
        category: 'Small Appliances',
        price: 3799.99,
        image: '/images/kitchenA.webp',
        brand: 'Bennett Read',
        model: 'BR1250SS',
        features: ['Sensor Cooking', 'Multiple Power Levels', 'Digital Display', 'Child Lock'],
        inStock: true
      },

      // Smeg Appliances
      {
        _id: '28',
        name: 'Smeg Retro Refrigerator',
        description: 'Stylish retro-style refrigerator with modern efficiency and vintage charm.',
        category: 'Refrigerators',
        price: 46999.99,
        image: '/images/images (4).jpeg',
        brand: 'smeg',
        model: 'FAB28URDB1',
        features: ['Retro Design', 'Energy Efficient', 'Adjustable Shelves', 'Vintage Handle'],
        inStock: true
      }
    ];

    // Filter by category if specified
    let appliances = sampleAppliances;
    if (category) {
      appliances = sampleAppliances.filter(app => 
        app.category.toLowerCase().includes(category.toLowerCase())
      );
    }

    res.status(200).json({
      success: true,
      count: appliances.length,
      appliances: appliances
    });

  } catch (error) {
    console.error('Get appliances error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Get single appliance by ID
app.get('/api/appliances/:id', async (req, res) => {
  try {
    const { id } = req.params;
    
    // Use the same appliances data as the main endpoint
    const sampleAppliances = [
      // SAMSUNG Appliances
      {
        _id: '1',
        name: 'Samsung French Door Refrigerator',
        description: 'Energy-efficient 28 cu. ft. French door refrigerator with water and ice dispenser.',
        category: 'Refrigerators',
        price: 34999.99,
        image: '/images/download(Fridge2).jpeg',
        brand: 'SAMSUNG',
        model: 'RF28R7351SG',
        features: ['Energy Star Certified', 'Water & Ice Dispenser', 'LED Lighting', 'Twin Cooling Plus'],
        inStock: true,
        specifications: {
          dimensions: '35.75" W x 70" H x 36.25" D',
          weight: '365 lbs',
          capacity: '28 cu. ft.',
          energyRating: 'ENERGY STAR',
          warranty: '1 Year Parts & Labor'
        }
      },
      {
        _id: '2',
        name: 'Samsung Smart Washing Machine',
        description: 'AI-powered 5.0 cu. ft. front load washer with SmartThings connectivity.',
        category: 'Washing Machines',
        price: 23999.99,
        image: '/images/Washing Machine.webp',
        brand: 'SAMSUNG',
        model: 'WF50R8500AV',
        features: ['AI Smart Dial', 'Steam Sanitize', 'SmartThings App', 'Super Speed Wash'],
        inStock: true,
        specifications: {
          dimensions: '27" W x 38.7" H x 34" D',
          weight: '220 lbs',
          capacity: '5.0 cu. ft.',
          energyRating: 'ENERGY STAR',
          warranty: '1 Year Parts & Labor'
        }
      },
      {
        _id: '3',
        name: 'Samsung 4K Smart TV',
        description: '65" QLED 4K Smart TV with Quantum Processor and HDR10+.',
        category: 'TVs & Entertainment',
        price: 32999.99,
        image: '/images/images (3).jpeg',
        brand: 'SAMSUNG',
        model: 'QN65Q70TAFXZA',
        features: ['QLED Technology', 'Quantum Processor', 'HDR10+', 'Smart TV Platform'],
        inStock: true,
        specifications: {
          dimensions: '57.1" W x 32.7" H x 2.3" D',
          weight: '55.1 lbs',
          screenSize: '65"',
          resolution: '4K UHD',
          warranty: '1 Year Limited'
        }
      },
      // Add more appliances for the demo - I'll include a few key ones
      {
        _id: '4',
        name: 'LG InstaView Refrigerator',
        description: 'Smart French door refrigerator with InstaView Door-in-Door technology.',
        category: 'Refrigerators',
        price: 39999.99,
        image: '/images/images (4).jpeg',
        brand: 'LG',
        model: 'LRFVS3006S',
        features: ['InstaView Technology', 'Door-in-Door', 'Smart Diagnosis', 'Energy Star'],
        inStock: true,
        specifications: {
          dimensions: '35.7" W x 70.1" H x 36.2" D',
          weight: '341 lbs',
          capacity: '30 cu. ft.',
          energyRating: 'ENERGY STAR',
          warranty: '1 Year Parts & Labor'
        }
      },
      {
        _id: '5',
        name: 'LG TurboWash Washing Machine',
        description: 'High-efficiency 4.5 cu. ft. front load washer with TurboWash technology.',
        category: 'Washing Machines',
        price: 16999.99,
        image: '/images/images (washingMachin2).jpeg',
        brand: 'LG',
        model: 'WM3900HWA',
        features: ['TurboWash Technology', 'Steam Clean', 'Smart Diagnosis', 'ENERGY STAR'],
        inStock: true,
        specifications: {
          dimensions: '27" W x 39" H x 30.2" D',
          weight: '220 lbs',
          capacity: '4.5 cu. ft.',
          energyRating: 'ENERGY STAR',
          warranty: '1 Year Parts & Labor'
        }
      }
    ];

    const appliance = sampleAppliances.find(app => app._id === id);
    
    if (!appliance) {
      return res.status(404).json({ error: 'Appliance not found' });
    }

    res.status(200).json({
      success: true,
      appliance: appliance
    });

  } catch (error) {
    console.error('Get appliance error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

app.post('/api/appliances', (req, res) => res.status(501).json({ error: 'POST /appliances not implemented' }));

// --- ENHANCED PRODUCT MANAGEMENT ---

// Create new product
app.post('/api/products', authenticateToken, async (req, res) => {
  try {
    const userData = req.user;
    
    // Check if user is admin
    if (!userData.isAdmin) {
      return res.status(403).json({ error: 'Admin access required' });
    }

    const {
      name, brand, category, price, originalPrice, description, images,
      stockQuantity, minStockLevel, sku, weight, dimensions, warranty,
      features, tags, isActive, isFeatured
    } = req.body;

    // Validate required fields
    if (!name || !brand || !category || !price) {
      return res.status(400).json({ error: 'Name, brand, category, and price are required' });
    }

    // Generate SKU if not provided
    const productSku = sku || `${brand.substring(0, 3).toUpperCase()}-${Date.now().toString().slice(-4)}`;

    const newProduct = {
      name,
      brand,
      category,
      price: parseFloat(price),
      originalPrice: parseFloat(originalPrice) || parseFloat(price),
      description: description || '',
      images: images || [],
      stockQuantity: parseInt(stockQuantity) || 0,
      minStockLevel: parseInt(minStockLevel) || 5,
      sku: productSku,
      weight: weight || '',
      dimensions: dimensions || { length: '', width: '', height: '' },
      warranty: warranty || '',
      features: features || [],
      tags: tags || [],
      isActive: isActive !== false,
      isFeatured: isFeatured === true,
      createdAt: new Date(),
      updatedAt: new Date()
    };

    const result = await appliancesCollection.insertOne(newProduct);
    
    if (result.insertedId) {
      res.status(201).json({
        message: 'Product created successfully',
        productId: result.insertedId,
        product: { ...newProduct, _id: result.insertedId }
      });
    } else {
      res.status(500).json({ error: 'Failed to create product' });
    }

  } catch (error) {
    console.error('Create product error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Update product
app.put('/api/products/:id', authenticateToken, async (req, res) => {
  try {
    const userData = req.user;
    
    // Check if user is admin
    if (!userData.isAdmin) {
      return res.status(403).json({ error: 'Admin access required' });
    }

    const productId = req.params.id;
    const updateData = req.body;

    // Remove _id from update data if present
    delete updateData._id;
    
    // Add updatedAt timestamp
    updateData.updatedAt = new Date();

    const result = await appliancesCollection.updateOne(
      { _id: new ObjectId(productId) },
      { $set: updateData }
    );

    if (result.matchedCount === 0) {
      return res.status(404).json({ error: 'Product not found' });
    }

    if (result.modifiedCount > 0) {
      res.json({ message: 'Product updated successfully' });
    } else {
      res.json({ message: 'No changes made to product' });
    }

  } catch (error) {
    console.error('Update product error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Delete product
app.delete('/api/products/:id', authenticateToken, async (req, res) => {
  try {
    const userData = req.user;
    
    // Check if user is admin
    if (!userData.isAdmin) {
      return res.status(403).json({ error: 'Admin access required' });
    }

    const productId = req.params.id;

    const result = await appliancesCollection.deleteOne({ _id: new ObjectId(productId) });

    if (result.deletedCount === 0) {
      return res.status(404).json({ error: 'Product not found' });
    }

    res.json({ message: 'Product deleted successfully' });

  } catch (error) {
    console.error('Delete product error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Bulk operations
app.post('/api/products/bulk', authenticateToken, async (req, res) => {
  try {
    const userData = req.user;
    
    // Check if user is admin
    if (!userData.isAdmin) {
      return res.status(403).json({ error: 'Admin access required' });
    }

    const { productIds, operation, data } = req.body;

    if (!productIds || !Array.isArray(productIds) || productIds.length === 0) {
      return res.status(400).json({ error: 'Product IDs array is required' });
    }

    if (!operation) {
      return res.status(400).json({ error: 'Operation type is required' });
    }

    let updateData = { updatedAt: new Date() };

    switch (operation) {
      case 'updateCategory':
        if (!data.category) {
          return res.status(400).json({ error: 'Category is required' });
        }
        updateData.category = data.category;
        break;

      case 'updateBrand':
        if (!data.brand) {
          return res.status(400).json({ error: 'Brand is required' });
        }
        updateData.brand = data.brand;
        break;

      case 'applyDiscount':
        if (!data.discount || data.discount <= 0 || data.discount >= 100) {
          return res.status(400).json({ error: 'Valid discount percentage (1-99) is required' });
        }
        // For discount, we need to update prices individually
        const discountFactor = 1 - (data.discount / 100);
        const products = await appliancesCollection.find({
          _id: { $in: productIds.map(id => new ObjectId(id)) }
        }).toArray();

        for (const product of products) {
          const newPrice = Math.round(product.price * discountFactor * 100) / 100;
          await appliancesCollection.updateOne(
            { _id: product._id },
            { $set: { price: newPrice, updatedAt: new Date() } }
          );
        }

        return res.json({ 
          message: `Discount of ${data.discount}% applied to ${products.length} products`,
          affectedProducts: products.length
        });

      case 'adjustPrice':
        if (data.priceAdjustment === undefined || data.priceAdjustment === null) {
          return res.status(400).json({ error: 'Price adjustment amount is required' });
        }
        // For price adjustment, we need to update prices individually
        const adjustment = parseFloat(data.priceAdjustment);
        const productsForAdjustment = await appliancesCollection.find({
          _id: { $in: productIds.map(id => new ObjectId(id)) }
        }).toArray();

        for (const product of productsForAdjustment) {
          const newPrice = Math.max(0, Math.round((product.price + adjustment) * 100) / 100);
          await appliancesCollection.updateOne(
            { _id: product._id },
            { $set: { price: newPrice, updatedAt: new Date() } }
          );
        }

        return res.json({ 
          message: `Price adjusted by R${adjustment} for ${productsForAdjustment.length} products`,
          affectedProducts: productsForAdjustment.length
        });

      case 'activate':
        updateData.isActive = true;
        break;

      case 'deactivate':
        updateData.isActive = false;
        break;

      case 'feature':
        updateData.isFeatured = true;
        break;

      case 'unfeature':
        updateData.isFeatured = false;
        break;

      default:
        return res.status(400).json({ error: 'Invalid operation type' });
    }

    const result = await appliancesCollection.updateMany(
      { _id: { $in: productIds.map(id => new ObjectId(id)) } },
      { $set: updateData }
    );

    res.json({ 
      message: `Bulk operation '${operation}' completed successfully`,
      affectedProducts: result.modifiedCount
    });

  } catch (error) {
    console.error('Bulk operation error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Get inventory status
app.get('/api/inventory', authenticateToken, async (req, res) => {
  try {
    const userData = req.user;
    
    // Check if user is admin
    if (!userData.isAdmin) {
      return res.status(403).json({ error: 'Admin access required' });
    }

    const products = await appliancesCollection.find({}).toArray();
    
    const lowStockProducts = products.filter(product => 
      product.stockQuantity <= product.minStockLevel
    );

    const totalValue = products.reduce((sum, product) => 
      sum + (product.price * product.stockQuantity), 0
    );

    const inventoryStats = {
      totalProducts: products.length,
      lowStockCount: lowStockProducts.length,
      totalValue: Math.round(totalValue * 100) / 100,
      lowStockProducts: lowStockProducts.map(product => ({
        _id: product._id,
        name: product.name,
        brand: product.brand,
        category: product.category,
        sku: product.sku,
        stockQuantity: product.stockQuantity,
        minStockLevel: product.minStockLevel
      }))
    };

    res.json(inventoryStats);

  } catch (error) {
    console.error('Inventory status error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Update stock quantity
app.patch('/api/products/:id/stock', authenticateToken, async (req, res) => {
  try {
    const userData = req.user;
    
    // Check if user is admin
    if (!userData.isAdmin) {
      return res.status(403).json({ error: 'Admin access required' });
    }

    const productId = req.params.id;
    const { stockQuantity } = req.body;

    if (stockQuantity === undefined || stockQuantity < 0) {
      return res.status(400).json({ error: 'Valid stock quantity is required' });
    }

    const result = await appliancesCollection.updateOne(
      { _id: new ObjectId(productId) },
      { 
        $set: { 
          stockQuantity: parseInt(stockQuantity),
          updatedAt: new Date()
        }
      }
    );

    if (result.matchedCount === 0) {
      return res.status(404).json({ error: 'Product not found' });
    }

    res.json({ message: 'Stock quantity updated successfully' });

  } catch (error) {
    console.error('Update stock error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Get categories
app.get('/api/categories', async (req, res) => {
  try {
    const categories = await appliancesCollection.aggregate([
      { $group: { _id: '$category', count: { $sum: 1 } } },
      { $project: { name: '$_id', productCount: '$count', _id: 0 } },
      { $sort: { name: 1 } }
    ]).toArray();

    res.json(categories);

  } catch (error) {
    console.error('Get categories error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Get brands
app.get('/api/brands', async (req, res) => {
  try {
    const brands = await appliancesCollection.aggregate([
      { $group: { _id: '$brand', count: { $sum: 1 } } },
      { $project: { name: '$_id', productCount: '$count', _id: 0 } },
      { $sort: { name: 1 } }
    ]).toArray();

    res.json(brands);

  } catch (error) {
    console.error('Get brands error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// --- END ENHANCED PRODUCT MANAGEMENT ---

// --- ORDERS ---
app.get('/api/orders', (req, res) => res.status(501).json({ error: 'GET /orders not implemented' }));
app.post('/api/orders', (req, res) => res.status(501).json({ error: 'POST /orders not implemented' }));

// --- PAYMENTS ---
app.post('/api/payments', (req, res) => res.status(501).json({ error: 'POST /payments not implemented' }));

// --- REVIEWS ---

// Get reviews for a product
app.get('/api/reviews', async (req, res) => {
  try {
    const { productId } = req.query;
    
    // Sample reviews data for demo
    const sampleReviews = [
      {
        _id: '1',
        productId: '1',
        userId: 'user1',
        userName: 'John Smith',
        rating: 5,
        comment: 'Excellent refrigerator! Very spacious and energy efficient. The water dispenser works perfectly.',
        createdAt: new Date('2024-10-01')
      },
      {
        _id: '2',
        productId: '1',
        userId: 'user2',
        userName: 'Sarah Johnson',
        rating: 4,
        comment: 'Great fridge overall. Only complaint is that it\'s quite heavy to move around.',
        createdAt: new Date('2024-10-05')
      },
      {
        _id: '3',
        productId: '2',
        userId: 'user3',
        userName: 'Mike Davis',
        rating: 5,
        comment: 'Amazing washing machine! The AI features really work well and clothes come out perfectly clean.',
        createdAt: new Date('2024-10-08')
      },
      {
        _id: '4',
        productId: '3',
        userId: 'user4',
        userName: 'Lisa Chen',
        rating: 4,
        comment: 'Beautiful TV with great picture quality. The QLED technology is impressive.',
        createdAt: new Date('2024-10-10')
      }
    ];

    let reviews = sampleReviews;
    if (productId) {
      reviews = sampleReviews.filter(review => review.productId === productId);
    }

    res.status(200).json({
      success: true,
      reviews: reviews
    });

  } catch (error) {
    console.error('Get reviews error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Create a new review
app.post('/api/reviews', verifyToken, async (req, res) => {
  try {
    const { productId, rating, comment } = req.body;

    // Validation
    if (!productId || !rating || !comment) {
      return res.status(400).json({ error: 'Product ID, rating, and comment are required' });
    }

    if (rating < 1 || rating > 5) {
      return res.status(400).json({ error: 'Rating must be between 1 and 5' });
    }

    // Get user info from token
    const userId = req.user.userId;
    
    // In a real app, you'd fetch the user's name from the database
    // For now, we'll use a placeholder
    const userName = req.user.email.split('@')[0]; // Use email username as display name

    const newReview = {
      _id: Date.now().toString(), // Simple ID generation for demo
      productId: productId,
      userId: userId,
      userName: userName,
      rating: parseInt(rating),
      comment: comment.trim(),
      createdAt: new Date()
    };

    // In a real app, you'd save to database
    // For now, just return success
    res.status(201).json({
      success: true,
      message: 'Review submitted successfully',
      review: newReview
    });

  } catch (error) {
    console.error('Create review error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// --- ADMIN ENDPOINTS ---

// Admin dashboard statistics
app.get('/api/admin/stats', verifyToken, verifyAdmin, async (req, res) => {
  try {
    // Mock data for now - replace with real database queries later
    const stats = {
      totalProducts: 25,
      totalOrders: 156,
      totalUsers: 89,
      totalRevenue: 156780,
      pendingOrders: 12,
      pendingReviews: 8
    };

    res.status(200).json({
      success: true,
      stats
    });
  } catch (error) {
    console.error('Admin stats error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Get all users for admin management
app.get('/api/admin/users', verifyToken, verifyAdmin, async (req, res) => {
  try {
    let users = [];
    
    if (usersCollection) {
      // Get all users but exclude password field
      users = await usersCollection.find({}, { 
        projection: { password: 0 } 
      }).toArray();
    } else {
      // Use temp users for fallback
      users = tempUsers.map(user => {
        const { password, ...userWithoutPassword } = user;
        return userWithoutPassword;
      });
    }

    res.status(200).json({
      success: true,
      users
    });
  } catch (error) {
    console.error('Admin get users error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Toggle user status (activate/deactivate)
app.put('/api/admin/users/:userId/status', verifyToken, verifyAdmin, async (req, res) => {
  try {
    const { userId } = req.params;
    const { isActive } = req.body;

    if (usersCollection) {
      const result = await usersCollection.updateOne(
        { _id: new ObjectId(userId) },
        { 
          $set: { 
            isActive: isActive,
            updatedAt: new Date()
          }
        }
      );

      if (result.matchedCount === 0) {
        return res.status(404).json({ error: 'User not found' });
      }
    } else {
      // Update temp user
      const userIndex = tempUsers.findIndex(user => user._id === userId);
      if (userIndex === -1) {
        return res.status(404).json({ error: 'User not found' });
      }
      tempUsers[userIndex].isActive = isActive;
      tempUsers[userIndex].updatedAt = new Date();
    }

    res.status(200).json({
      success: true,
      message: `User ${isActive ? 'activated' : 'deactivated'} successfully`
    });
  } catch (error) {
    console.error('Admin toggle user status error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Get all orders for admin management
app.get('/api/admin/orders', verifyToken, verifyAdmin, async (req, res) => {
  try {
    // Mock orders data for now
    const orders = [
      {
        _id: '1',
        orderNumber: 'ORD-2024-001',
        customerName: 'John Doe',
        customerEmail: 'john@example.com',
        items: [
          { name: 'Samsung Washing Machine', price: 8999, quantity: 1 }
        ],
        total: 8999,
        status: 'pending',
        paymentStatus: 'paid',
        createdAt: new Date('2024-01-15'),
        shippingAddress: {
          street: '123 Main St',
          city: 'Cape Town',
          province: 'Western Cape',
          postalCode: '8001'
        }
      },
      {
        _id: '2',
        orderNumber: 'ORD-2024-002',
        customerName: 'Jane Smith',
        customerEmail: 'jane@example.com',
        items: [
          { name: 'LG Refrigerator', price: 15999, quantity: 1 }
        ],
        total: 15999,
        status: 'processing',
        paymentStatus: 'paid',
        createdAt: new Date('2024-01-16'),
        shippingAddress: {
          street: '456 Oak Ave',
          city: 'Johannesburg',
          province: 'Gauteng',
          postalCode: '2000'
        }
      }
    ];

    res.status(200).json({
      success: true,
      orders
    });
  } catch (error) {
    console.error('Admin get orders error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Update order status
app.put('/api/admin/orders/:orderId/status', verifyToken, verifyAdmin, async (req, res) => {
  try {
    const { orderId } = req.params;
    const { status } = req.body;

    // Validate status
    const validStatuses = ['pending', 'processing', 'shipped', 'delivered', 'cancelled'];
    if (!validStatuses.includes(status)) {
      return res.status(400).json({ error: 'Invalid order status' });
    }

    // For now, just return success (implement with real database later)
    res.status(200).json({
      success: true,
      message: `Order status updated to ${status}`
    });
  } catch (error) {
    console.error('Admin update order status error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Get all reviews for moderation
app.get('/api/admin/reviews', verifyToken, verifyAdmin, async (req, res) => {
  try {
    let reviews = [];
    
    if (reviewsCollection) {
      reviews = await reviewsCollection.find({}).sort({ createdAt: -1 }).toArray();
    } else {
      // Mock reviews for fallback
      reviews = [
        {
          _id: '1',
          applianceId: 'washing-machine-1',
          applianceName: 'Samsung Washing Machine',
          customerName: 'John Doe',
          rating: 5,
          comment: 'Great washing machine, very efficient!',
          status: 'pending',
          createdAt: new Date('2024-01-15')
        },
        {
          _id: '2',
          applianceId: 'refrigerator-1',
          applianceName: 'LG Refrigerator',
          customerName: 'Jane Smith',
          rating: 4,
          comment: 'Good fridge but could be quieter.',
          status: 'approved',
          createdAt: new Date('2024-01-16')
        }
      ];
    }

    res.status(200).json({
      success: true,
      reviews
    });
  } catch (error) {
    console.error('Admin get reviews error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Moderate review (approve/reject)
app.put('/api/admin/reviews/:reviewId/moderate', verifyToken, verifyAdmin, async (req, res) => {
  try {
    const { reviewId } = req.params;
    const { action } = req.body; // 'approve' or 'reject'

    if (!['approve', 'reject'].includes(action)) {
      return res.status(400).json({ error: 'Invalid moderation action' });
    }

    const status = action === 'approve' ? 'approved' : 'rejected';

    if (reviewsCollection) {
      const result = await reviewsCollection.updateOne(
        { _id: new ObjectId(reviewId) },
        { 
          $set: { 
            status: status,
            moderatedAt: new Date(),
            moderatedBy: req.user.email
          }
        }
      );

      if (result.matchedCount === 0) {
        return res.status(404).json({ error: 'Review not found' });
      }
    }

    res.status(200).json({
      success: true,
      message: `Review ${action}d successfully`
    });
  } catch (error) {
    console.error('Admin moderate review error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Create new product (admin only)
app.post('/api/admin/products', verifyToken, verifyAdmin, async (req, res) => {
  try {
    const {
      name,
      brand,
      category,
      price,
      description,
      specifications,
      imageUrl,
      inStock
    } = req.body;

    // Validate required fields
    if (!name || !brand || !category || !price) {
      return res.status(400).json({ error: 'Missing required fields' });
    }

    const newProduct = {
      name: name.trim(),
      brand: brand.trim(),
      category: category.trim(),
      price: parseFloat(price),
      description: description?.trim() || '',
      specifications: specifications || {},
      imageUrl: imageUrl?.trim() || '',
      inStock: inStock !== undefined ? inStock : true,
      createdAt: new Date(),
      updatedAt: new Date(),
      createdBy: req.user.email
    };

    if (appliancesCollection) {
      const result = await appliancesCollection.insertOne(newProduct);
      newProduct._id = result.insertedId;
    } else {
      newProduct._id = Date.now().toString();
    }

    res.status(201).json({
      success: true,
      message: 'Product created successfully',
      product: newProduct
    });
  } catch (error) {
    console.error('Admin create product error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Update product (admin only)
app.put('/api/admin/products/:productId', verifyToken, verifyAdmin, async (req, res) => {
  try {
    const { productId } = req.params;
    const updateData = { ...req.body };
    
    // Remove fields that shouldn't be updated directly
    delete updateData._id;
    delete updateData.createdAt;
    delete updateData.createdBy;
    
    // Add updated timestamp
    updateData.updatedAt = new Date();
    updateData.updatedBy = req.user.email;

    if (appliancesCollection) {
      const result = await appliancesCollection.updateOne(
        { _id: new ObjectId(productId) },
        { $set: updateData }
      );

      if (result.matchedCount === 0) {
        return res.status(404).json({ error: 'Product not found' });
      }
    }

    res.status(200).json({
      success: true,
      message: 'Product updated successfully'
    });
  } catch (error) {
    console.error('Admin update product error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Delete product (admin only)
app.delete('/api/admin/products/:productId', verifyToken, verifyAdmin, async (req, res) => {
  try {
    const { productId } = req.params;

    if (appliancesCollection) {
      const result = await appliancesCollection.deleteOne({ _id: new ObjectId(productId) });

      if (result.deletedCount === 0) {
        return res.status(404).json({ error: 'Product not found' });
      }
    }

    res.status(200).json({
      success: true,
      message: 'Product deleted successfully'
    });
  } catch (error) {
    console.error('Admin delete product error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Start server
async function startServer() {
  try {
    console.log('🚀 Starting HalfSec API server...');
    
    // Must connect to database first - no fallback
    await connectToDatabase();
    
    // Only start server if database connection is successful
    app.listen(port, () => {
      console.log(`\n🎉 HalfSec API Server Started Successfully!`);
      console.log(`🌐 Server URL: http://localhost:${port}`);
      console.log(`💾 Database: MongoDB Atlas (${db.databaseName})`);
      console.log(`🔒 Authentication: bcrypt + JWT enabled`);
      console.log(`✅ Ready to accept requests!\n`);
    });
  } catch (error) {
    console.error('\n💥 Server startup failed!');
    console.error('Cannot start server without database connection.');
    process.exit(1);
  }
}

startServer();
